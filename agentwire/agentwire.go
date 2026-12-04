// Package agentwire frames the calls between the host and bugnet-run agent on vsock port 52
package agentwire

import (
	"bytes"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

// Port is the vsock port bugnet-run agent listens on
const Port = 52

// headerSize is the kind byte and the 4-byte big-endian payload length
const headerSize = 5

// Wire caps that WriteFrame keeps and DefaultLimits returns
const (
	maxFrame = 1 << 20
	maxJSON  = 64 << 10
	maxRate  = 2000
)

// Kind names what a frame carries
type Kind byte

// Frame kinds
const (
	// KindReq carries the JSON Request that opens a call
	KindReq Kind = 'q'
	// KindOut carries stdout bytes of an exec
	KindOut Kind = 'o'
	// KindData carries file bytes
	KindData Kind = 'd'
	// KindEnd carries the JSON End that closes a call
	KindEnd Kind = 'e'
)

func (k Kind) known() bool {
	switch k {
	case KindReq, KindOut, KindData, KindEnd:
		return true
	}
	return false
}

func (k Kind) carriesJSON() bool { return k == KindReq || k == KindEnd }

// Calls a Request names
const (
	CallPing      = "ping"
	CallIdentity  = "identity"
	CallExec      = "exec"
	CallRead      = "read"
	CallWrite     = "write"
	CallList      = "list"
	CallStat      = "stat"
	CallOpenRead  = "open_read"
	CallOpenWrite = "open_write"
	CallRealpath  = "realpath"
)

// Codes an End carries, the empty code meaning success
const (
	CodeNotFound = "not_found"
	CodeNoSpace  = "no_space"
	CodeInvalid  = "invalid"
	CodeInternal = "internal"
)

// Frame is one kind byte and its payload
type Frame struct {
	Kind    Kind
	Payload []byte
}

// Limits caps what a Reader takes from a peer it does not trust
type Limits struct {
	// MaxFrame caps the payload of one frame in bytes
	MaxFrame int
	// MaxJSON caps the JSON body DecodeJSON takes in bytes
	MaxJSON int
	// FramesPerSecond caps the frames that arrive inside any one second
	FramesPerSecond int
	// Deadline ends the call once reached, the zero time meaning no deadline
	Deadline time.Time
}

// DefaultLimits returns the wire caps, 1 MiB frames, 64 KiB JSON, 2,000 frames a second
func DefaultLimits() Limits {
	return Limits{MaxFrame: maxFrame, MaxJSON: maxJSON, FramesPerSecond: maxRate}
}

// withDefaults gives each cap at zero or below its default
func (l Limits) withDefaults() Limits {
	if l.MaxFrame <= 0 {
		l.MaxFrame = maxFrame
	}
	if l.MaxJSON <= 0 {
		l.MaxJSON = maxJSON
	}
	if l.FramesPerSecond <= 0 {
		l.FramesPerSecond = maxRate
	}
	return l
}

var (
	// ErrTooLarge means a frame announced a payload over MaxFrame
	ErrTooLarge = errors.New("agentwire: frame too large")
	// ErrJSONTooLarge means a JSON body is over MaxJSON
	ErrJSONTooLarge = errors.New("agentwire: JSON body too large")
	// ErrUnknownKind means a frame has a kind byte the wire does not define
	ErrUnknownKind = errors.New("agentwire: unknown frame kind")
	// ErrFlood means more than FramesPerSecond frames arrived inside one second
	ErrFlood = errors.New("agentwire: too many frames a second")
	// ErrDeadline means the call reached its deadline
	ErrDeadline = errors.New("agentwire: call past its deadline")
)

// WriteFrame writes f to w in one Write call, refusing an unknown kind or a payload over 1 MiB
func WriteFrame(w io.Writer, f Frame) error {
	if !f.Kind.known() {
		return fmt.Errorf("%w %#x", ErrUnknownKind, byte(f.Kind))
	}
	if len(f.Payload) > maxFrame {
		return fmt.Errorf("%w, %d bytes over %d", ErrTooLarge, len(f.Payload), maxFrame)
	}
	b := make([]byte, headerSize+len(f.Payload))
	b[0] = byte(f.Kind)
	binary.BigEndian.PutUint32(b[1:headerSize], uint32(len(f.Payload)))
	copy(b[headerSize:], f.Payload)
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return err
}

// Reader reads frames from a peer it does not trust, checking each against its Limits
type Reader struct {
	r    io.Reader
	l    Limits
	now  func() time.Time
	hdr  [headerSize]byte
	base time.Time       // arrival of the first frame
	seen []time.Duration // arrivals after base of the last FramesPerSecond frames, as a ring
	head int             // index of the oldest arrival in seen once it is full
	err  error           // the error that ended the stream
}

// NewReader returns a Reader over r, zero caps at defaults, and sets r's read deadline to Deadline
func NewReader(r io.Reader, l Limits) *Reader {
	l = l.withDefaults()
	if d, ok := r.(interface{ SetReadDeadline(time.Time) error }); ok && !l.Deadline.IsZero() {
		// a peer silent inside a frame meets the deadline too where r supports one
		_ = d.SetReadDeadline(l.Deadline)
	}
	return &Reader{r: r, l: l, now: time.Now}
}

// Next returns the next frame, io.EOF at a clean end, and after any error only that error
func (r *Reader) Next() (Frame, error) {
	if r.err != nil {
		return Frame{}, r.err
	}
	f, err := r.next()
	if err != nil {
		r.err = err
		return Frame{}, err
	}
	return f, nil
}

func (r *Reader) next() (Frame, error) {
	if err := r.pastDeadline(); err != nil {
		return Frame{}, err
	}
	if _, err := io.ReadFull(r.r, r.hdr[:]); err != nil {
		return Frame{}, readErr(err, false)
	}
	k, n := Kind(r.hdr[0]), binary.BigEndian.Uint32(r.hdr[1:])
	if !k.known() {
		return Frame{}, fmt.Errorf("%w %#x", ErrUnknownKind, r.hdr[0])
	}
	if uint64(n) > uint64(r.l.MaxFrame) {
		return Frame{}, fmt.Errorf("%w, %d bytes over %d", ErrTooLarge, n, r.l.MaxFrame)
	}
	if err := r.count(); err != nil {
		return Frame{}, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r.r, p); err != nil {
		return Frame{}, readErr(err, true)
	}
	if err := r.pastDeadline(); err != nil {
		return Frame{}, err
	}
	return Frame{Kind: k, Payload: p}, nil
}

func (r *Reader) pastDeadline() error {
	if !r.l.Deadline.IsZero() && !r.now().Before(r.l.Deadline) {
		return ErrDeadline
	}
	return nil
}

// count records an arrival, refusing it when FramesPerSecond came inside the second before it
func (r *Reader) count() error {
	at := r.now()
	if len(r.seen) == 0 {
		r.base = at
	}
	d := at.Sub(r.base)
	if len(r.seen) < r.l.FramesPerSecond {
		r.seen = append(r.seen, d)
		return nil
	}
	if d-r.seen[r.head] < time.Second {
		return fmt.Errorf("%w, over %d", ErrFlood, r.l.FramesPerSecond)
	}
	r.seen[r.head] = d
	r.head = (r.head + 1) % len(r.seen)
	return nil
}

// readErr names a failed read, the stream ending inside a frame being io.ErrUnexpectedEOF
func readErr(err error, inFrame bool) error {
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return ErrDeadline
	case inFrame && errors.Is(err, io.EOF):
		return io.ErrUnexpectedEOF
	}
	return err
}

// Request is the JSON body of a req frame
type Request struct {
	// Call is one of the Call constants
	Call          string            `json:"call"`
	Argv          []string          `json:"argv,omitempty"`
	Cwd           string            `json:"cwd,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
	Path          string            `json:"path,omitempty"`
	Offset        int64             `json:"offset,omitempty"`
	Length        int64             `json:"length,omitempty"`
	Mode          uint32            `json:"mode,omitempty"`
	Depth         int               `json:"depth,omitempty"`
	Limit         int               `json:"limit,omitempty"`
	Size          int64             `json:"size,omitempty"`
	SHA256        string            `json:"sha256,omitempty"`
	ClockUnixNano int64             `json:"clock,omitempty"`
	Entropy       []byte            `json:"entropy,omitempty"`
	MachineID     string            `json:"machine_id,omitempty"`
	BootID        string            `json:"boot_id,omitempty"`
}

// Entry describes one file as list and stat report it
type Entry struct {
	Path        string
	Size        int64
	IsDir       bool
	Regular     bool
	Mode        uint32
	ModUnixNano int64
}

// End is the JSON body of an end frame, the result of a call
type End struct {
	// Code is empty on success, else one of the Code constants
	Code      string  `json:"code,omitempty"`
	Exit      *int    `json:"exit,omitempty"`
	EOF       bool    `json:"eof,omitempty"`
	Entry     *Entry  `json:"entry,omitempty"`
	Entries   []Entry `json:"entries,omitempty"`
	Truncated bool    `json:"truncated,omitempty"`
	Path      string  `json:"path,omitempty"`
}

// strict refuses unknown, duplicate and case-folded member names and invalid UTF-8
var strict = json.JoinOptions(
	json.RejectUnknownMembers(true),
	json.MatchCaseInsensitiveNames(false),
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
)

// DecodeJSON decodes a req or end body into v, which must be one object of known members
func DecodeJSON(f Frame, l Limits, v any) error {
	if !f.Kind.known() {
		return fmt.Errorf("%w %#x", ErrUnknownKind, byte(f.Kind))
	}
	if !f.Kind.carriesJSON() {
		return fmt.Errorf("agentwire: a %q frame carries no JSON", f.Kind)
	}
	l = l.withDefaults()
	if len(f.Payload) > l.MaxJSON {
		return fmt.Errorf("%w, %d bytes over %d", ErrJSONTooLarge, len(f.Payload), l.MaxJSON)
	}
	if b := bytes.TrimLeft(f.Payload, " \t\r\n"); len(b) == 0 || b[0] != '{' {
		return errors.New("agentwire: a JSON body is not an object")
	}
	return json.Unmarshal(f.Payload, v, strict)
}
