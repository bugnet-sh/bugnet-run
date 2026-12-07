package agentwire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

var allKinds = []Kind{KindReq, KindOut, KindData, KindEnd}

func header(k Kind, n uint32) []byte {
	b := make([]byte, 5)
	b[0] = byte(k)
	binary.BigEndian.PutUint32(b[1:], n)
	return b
}

func emptyFrames(k Kind, count int) []byte {
	return bytes.Repeat(header(k, 0), count)
}

// tripwire fails the test if the reader reads past the bytes it was meant to stop at
type tripwire struct{ t *testing.T }

func (w tripwire) Read([]byte) (int, error) {
	w.t.Error("the reader read past the header")
	return 0, io.EOF
}

// counting counts the bytes read through it
type counting struct {
	r io.Reader
	n int
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// fakeClock makes r read the time from the returned pointer
func fakeClock(r *Reader, start time.Time) *time.Time {
	now := start
	r.now = func() time.Time { return now }
	return &now
}

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	var want []Frame
	size := 0
	for _, k := range allKinds {
		for _, n := range []int{0, 1, 1 << 20} {
			p := make([]byte, n)
			for i := range p {
				p[i] = byte(i*7 + int(k))
			}
			f := Frame{Kind: k, Payload: p}
			if err := WriteFrame(&buf, f); err != nil {
				t.Fatalf("WriteFrame(%q, %d bytes): %v", k, n, err)
			}
			want = append(want, f)
			size += 5 + n
		}
	}
	if buf.Len() != size {
		t.Fatalf("wire holds %d bytes, want %d", buf.Len(), size)
	}
	r := NewReader(&buf, DefaultLimits())
	for i, w := range want {
		got, err := r.Next()
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if got.Kind != w.Kind || !bytes.Equal(got.Payload, w.Payload) {
			t.Fatalf("frame %d: got %q with %d bytes, want %q with %d bytes", i, got.Kind,
				len(got.Payload), w.Kind, len(w.Payload))
		}
	}
	if _, err := r.Next(); err != io.EOF {
		t.Fatalf("after the last frame got %v, want io.EOF", err)
	}
}

func TestWireFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Frame{Kind: KindOut, Payload: []byte("hi")}); err != nil {
		t.Fatal(err)
	}
	want := []byte{'o', 0, 0, 0, 2, 'h', 'i'}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("wire % x, want % x", buf.Bytes(), want)
	}
	if Port != 52 {
		t.Fatalf("Port %d, want 52", Port)
	}
	l := DefaultLimits()
	if l.MaxFrame != 1<<20 || l.MaxJSON != 64<<10 || l.FramesPerSecond != 2000 ||
		!l.Deadline.IsZero() {
		t.Fatalf("DefaultLimits %+v", l)
	}
}

func TestReaderReadsSplitInput(t *testing.T) {
	var buf bytes.Buffer
	for _, k := range allKinds {
		if err := WriteFrame(&buf, Frame{Kind: k, Payload: []byte("payload")}); err != nil {
			t.Fatal(err)
		}
	}
	for name, src := range map[string]io.Reader{
		"one byte": iotest.OneByteReader(bytes.NewReader(buf.Bytes())),
		"half":     iotest.HalfReader(bytes.NewReader(buf.Bytes())),
		"eof data": iotest.DataErrReader(bytes.NewReader(buf.Bytes())),
	} {
		r := NewReader(src, DefaultLimits())
		for _, k := range allKinds {
			f, err := r.Next()
			if err != nil || f.Kind != k || string(f.Payload) != "payload" {
				t.Fatalf("%s: got %q %q %v", name, f.Kind, f.Payload, err)
			}
		}
		if _, err := r.Next(); err != io.EOF {
			t.Fatalf("%s: got %v, want io.EOF", name, err)
		}
	}
}

func TestReaderRejectsOversize(t *testing.T) {
	for _, n := range []uint32{1<<20 + 1, 1<<32 - 1} {
		src := &counting{r: io.MultiReader(bytes.NewReader(header(KindOut, n)), tripwire{t})}
		r := NewReader(src, DefaultLimits())
		f, err := r.Next()
		if !errors.Is(err, ErrTooLarge) {
			t.Fatalf("announced %d: got %v, want ErrTooLarge", n, err)
		}
		if f.Kind != 0 || f.Payload != nil {
			t.Fatalf("announced %d: got a frame %q with %d bytes", n, f.Kind, len(f.Payload))
		}
		if src.n != 5 {
			t.Fatalf("announced %d: read %d bytes, want the 5 of the header", n, src.n)
		}
	}
	l := DefaultLimits()
	l.MaxFrame = 100
	ok := append(header(KindData, 100), make([]byte, 100)...)
	r := NewReader(bytes.NewReader(append(ok, header(KindData, 101)...)), l)
	if f, err := r.Next(); err != nil || len(f.Payload) != 100 {
		t.Fatalf("a frame at MaxFrame got %d bytes and %v", len(f.Payload), err)
	}
	if _, err := r.Next(); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a frame over MaxFrame got %v, want ErrTooLarge", err)
	}
}

func TestReaderRejectsCutFrame(t *testing.T) {
	good := append(header(KindOut, 2), 'o', 'k')
	cases := map[string][]byte{
		"payload cut at 40": append(header(KindOut, 100), make([]byte, 40)...),
		"no payload":        header(KindData, 100),
		"header cut":        header(KindOut, 100)[:3],
		"one header byte":   {byte(KindEnd)},
		"after a good one":  append(append([]byte{}, good...), header(KindEnd, 9)[:4]...),
	}
	for name, in := range cases {
		r := NewReader(bytes.NewReader(in), DefaultLimits())
		f, err := r.Next()
		if name == "after a good one" {
			if err != nil || string(f.Payload) != "ok" {
				t.Fatalf("%s: first frame %q %v", name, f.Payload, err)
			}
			f, err = r.Next()
		}
		if err != io.ErrUnexpectedEOF {
			t.Fatalf("%s: got %v, want io.ErrUnexpectedEOF", name, err)
		}
		if f.Kind != 0 || f.Payload != nil {
			t.Fatalf("%s: got a short frame %q with %d bytes", name, f.Kind, len(f.Payload))
		}
		if _, again := r.Next(); again != io.ErrUnexpectedEOF {
			t.Fatalf("%s: the next call got %v, want the same error", name, again)
		}
	}
}

func TestUnknownKind(t *testing.T) {
	for _, k := range []Kind{'z', 0, 'Q', 'O', 0xff} {
		src := io.MultiReader(bytes.NewReader(header(k, 3)), tripwire{t})
		r := NewReader(src, DefaultLimits())
		if _, err := r.Next(); !errors.Is(err, ErrUnknownKind) {
			t.Fatalf("kind %#x got %v, want ErrUnknownKind", byte(k), err)
		}
		var buf bytes.Buffer
		if err := WriteFrame(&buf, Frame{Kind: k}); !errors.Is(err, ErrUnknownKind) {
			t.Fatalf("WriteFrame kind %#x got %v, want ErrUnknownKind", byte(k), err)
		}
		if buf.Len() != 0 {
			t.Fatalf("WriteFrame kind %#x wrote %d bytes", byte(k), buf.Len())
		}
	}
}

func TestFlood(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	r := NewReader(bytes.NewReader(emptyFrames(KindOut, 2001)), DefaultLimits())
	now := fakeClock(r, t0)
	for i := range 2000 {
		*now = t0.Add(time.Duration(i) * 400 * time.Microsecond)
		if _, err := r.Next(); err != nil {
			t.Fatalf("frame %d: %v", i+1, err)
		}
	}
	*now = t0.Add(2000 * 400 * time.Microsecond)
	if _, err := r.Next(); !errors.Is(err, ErrFlood) {
		t.Fatalf("frame 2001 inside one second got %v, want ErrFlood", err)
	}

	r = NewReader(bytes.NewReader(emptyFrames(KindData, 6000)), DefaultLimits())
	now = fakeClock(r, t0)
	for i := range 6000 {
		*now = t0.Add(time.Duration(i) * (time.Second / 2000))
		if _, err := r.Next(); err != nil {
			t.Fatalf("2000 a second, frame %d: %v", i+1, err)
		}
	}

	r = NewReader(bytes.NewReader(emptyFrames(KindOut, 4001)), DefaultLimits())
	now = fakeClock(r, t0)
	for i := range 4000 {
		if i == 2000 {
			*now = t0.Add(time.Second)
		}
		if _, err := r.Next(); err != nil {
			t.Fatalf("two bursts a second apart, frame %d: %v", i+1, err)
		}
	}
	if _, err := r.Next(); !errors.Is(err, ErrFlood) {
		t.Fatalf("frame 2001 of the second burst got %v, want ErrFlood", err)
	}
}

func TestDeadline(t *testing.T) {
	frame := append(header(KindOut, 1), 'x')
	l := DefaultLimits()
	l.Deadline = time.Now().Add(-time.Second)
	src := &counting{r: bytes.NewReader(frame)}
	r := NewReader(src, l)
	if _, err := r.Next(); !errors.Is(err, ErrDeadline) {
		t.Fatalf("a past deadline got %v, want ErrDeadline", err)
	}
	if src.n != 0 {
		t.Fatalf("a past deadline read %d bytes", src.n)
	}

	t0 := time.Unix(1_700_000_000, 0)
	l.Deadline = t0.Add(time.Second)
	r = NewReader(bytes.NewReader(bytes.Repeat(frame, 2)), l)
	now := fakeClock(r, t0)
	if _, err := r.Next(); err != nil {
		t.Fatalf("before the deadline: %v", err)
	}
	*now = l.Deadline
	if _, err := r.Next(); !errors.Is(err, ErrDeadline) {
		t.Fatalf("at the deadline got %v, want ErrDeadline", err)
	}
}

func TestDeadlineEndsABlockedRead(t *testing.T) {
	for _, sent := range [][]byte{nil, header(KindData, 10)} {
		host, guest := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			if len(sent) > 0 {
				_, _ = guest.Write(sent)
			}
		}()
		l := DefaultLimits()
		l.Deadline = time.Now().Add(100 * time.Millisecond)
		got := make(chan error, 1)
		go func() {
			_, err := NewReader(host, l).Next()
			got <- err
		}()
		var err error
		select {
		case err = <-got:
		case <-time.After(2 * time.Second):
			_ = host.Close()
			<-got
			t.Fatalf("%d bytes then silence still blocked after 2 s", len(sent))
		}
		if !errors.Is(err, ErrDeadline) {
			t.Fatalf("%d bytes then silence got %v, want ErrDeadline", len(sent), err)
		}
		_ = host.Close()
		_ = guest.Close()
		<-done
	}
}

func TestZeroLimitsTakeDefaults(t *testing.T) {
	r := NewReader(bytes.NewReader(header(KindOut, 1<<20+1)), Limits{})
	if _, err := r.Next(); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("zero MaxFrame got %v, want ErrTooLarge at the default", err)
	}
	r = NewReader(bytes.NewReader(emptyFrames(KindOut, 2001)), Limits{})
	fakeClock(r, time.Unix(1_700_000_000, 0))
	var err error
	for range 2001 {
		if _, err = r.Next(); err != nil {
			break
		}
	}
	if !errors.Is(err, ErrFlood) {
		t.Fatalf("zero FramesPerSecond got %v, want ErrFlood at the default", err)
	}
	big := Frame{Kind: KindReq, Payload: jsonOfSize(64<<10 + 1)}
	if err := DecodeJSON(big, Limits{}, &Request{}); !errors.Is(err, ErrJSONTooLarge) {
		t.Fatalf("zero MaxJSON got %v, want ErrJSONTooLarge at the default", err)
	}
}

func TestWriteFrameRefusesAndWritesOnce(t *testing.T) {
	var buf bytes.Buffer
	err := WriteFrame(&buf, Frame{Kind: KindData, Payload: make([]byte, 1<<20+1)})
	if !errors.Is(err, ErrTooLarge) || buf.Len() != 0 {
		t.Fatalf("a payload over 1 MiB got %v and %d bytes written", err, buf.Len())
	}
	w := &callCounter{}
	if err := WriteFrame(w, Frame{Kind: KindData, Payload: make([]byte, 1<<20)}); err != nil {
		t.Fatal(err)
	}
	if w.calls != 1 || w.n != 5+1<<20 {
		t.Fatalf("%d Write calls with %d bytes, want 1 with %d", w.calls, w.n, 5+1<<20)
	}
	if err := WriteFrame(shortWriter{}, Frame{Kind: KindOut, Payload: []byte("x")}); err !=
		io.ErrShortWrite {
		t.Fatalf("a short write got %v, want io.ErrShortWrite", err)
	}
}

type callCounter struct{ calls, n int }

func (c *callCounter) Write(p []byte) (int, error) {
	c.calls++
	c.n += len(p)
	return len(p), nil
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

// jsonOfSize returns a valid req body of exactly n bytes
func jsonOfSize(n int) []byte {
	head, tail := `{"call":"ping","path":"`, `"}`
	return []byte(head + strings.Repeat("a", n-len(head)-len(tail)) + tail)
}

func TestJSONCap(t *testing.T) {
	l := DefaultLimits()
	var buf bytes.Buffer
	for _, n := range []int{64 << 10, 64<<10 + 1} {
		if err := WriteFrame(&buf, Frame{Kind: KindReq, Payload: jsonOfSize(n)}); err != nil {
			t.Fatal(err)
		}
	}
	r := NewReader(&buf, l)
	// The frame cap is 1 MiB, so both frames pass and only DecodeJSON holds the JSON cap
	at, err := r.Next()
	if err != nil {
		t.Fatalf("a frame of 64 KiB: %v", err)
	}
	over, err := r.Next()
	if err != nil {
		t.Fatalf("a frame of 64 KiB + 1: %v", err)
	}
	var req Request
	if err := DecodeJSON(at, l, &req); err != nil || req.Call != CallPing {
		t.Fatalf("a req of 64 KiB got %+v and %v", req.Call, err)
	}
	if len(req.Path) != 64<<10-len(`{"call":"ping","path":""}`) {
		t.Fatalf("path of %d bytes", len(req.Path))
	}
	req = Request{}
	if err := DecodeJSON(over, l, &req); !errors.Is(err, ErrJSONTooLarge) {
		t.Fatalf("a req of 64 KiB + 1 got %v, want ErrJSONTooLarge", err)
	}
	if req.Call != "" {
		t.Fatalf("a refused req still filled %q", req.Call)
	}
	unknown := Frame{Kind: KindReq, Payload: []byte(`{"call":"exec","shell":"sh"}`)}
	if err := DecodeJSON(unknown, l, &req); err == nil {
		t.Fatal("an unknown JSON field was accepted")
	}
}

func TestDecodeJSONIsStrict(t *testing.T) {
	l := DefaultLimits()
	for name, body := range map[string]string{
		"unknown field":    `{"call":"ping","shell":true}`,
		"name in caps":     `{"CALL":"ping"}`,
		"name in title":    `{"Call":"ping"}`,
		"duplicate name":   `{"call":"ping","call":"exec"}`,
		"trailing value":   `{"call":"ping"}{}`,
		"trailing garbage": `{"call":"ping"} x`,
		"bad utf-8":        "{\"call\":\"\xff\"}",
		"empty":            ``,
		"null":             `null`,
		"array":            `[]`,
		"string":           `"ping"`,
		"wrong type":       `{"call":1}`,
		"fraction":         `{"call":"read","offset":1.5}`,
		"negative mode":    `{"call":"write","mode":-1}`,
		"cut":              `{"call":"ping"`,
	} {
		var req Request
		if err := DecodeJSON(Frame{Kind: KindReq, Payload: []byte(body)}, l, &req); err == nil {
			t.Errorf("%s: %q was accepted as %+v", name, body, req)
		}
	}
	for _, k := range []Kind{KindOut, KindData, 'z'} {
		if err := DecodeJSON(Frame{Kind: k, Payload: []byte(`{}`)}, l, &End{}); err == nil {
			t.Errorf("kind %#x was decoded as JSON", byte(k))
		}
	}
	if err := DecodeJSON(Frame{Kind: KindEnd, Payload: []byte(`{"exit":0,"signal":9}`)}, l,
		&End{}); err == nil {
		t.Error("an end with an unknown field was accepted")
	}
	if err := DecodeJSON(Frame{Kind: KindEnd, Payload: []byte(" {}\n")}, l, &End{}); err != nil {
		t.Errorf("an end of {} with spaces got %v", err)
	}
}

func TestRequestAndEndDecodeWhatJSONEncodes(t *testing.T) {
	l := DefaultLimits()
	req := Request{
		Call: CallExec, Argv: []string{"sh", "-c", "echo <&>"}, Cwd: "/root",
		Env: map[string]string{"A": "1", "B": "é"}, Path: "/a/b", Offset: 3, Length: 4,
		Mode: 0o755, Depth: 2, Limit: 10, Size: 1 << 40, SHA256: strings.Repeat("ab", 32),
		ClockUnixNano: 1_700_000_000_123_456_789, Entropy: []byte{0, 1, 2, 255},
		MachineID: "0123456789abcdef0123456789abcdef", BootID: "b0b0",
	}
	exit := 5
	end := End{
		Code: CodeNoSpace, Exit: &exit, EOF: true, Truncated: true, Path: "/real",
		Entry:   &Entry{Path: "/a", Size: 9, Regular: true, Mode: 0o644, ModUnixNano: 7},
		Entries: []Entry{{Path: "/d", IsDir: true, Mode: 0o20000000755}, {Path: "/f"}},
	}
	for _, c := range []struct {
		kind      Kind
		in, empty any
	}{{KindReq, &req, &Request{}}, {KindEnd, &end, &End{}}} {
		b, err := json.Marshal(c.in)
		if err != nil {
			t.Fatal(err)
		}
		if err := DecodeJSON(Frame{Kind: c.kind, Payload: b}, l, c.empty); err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		if !reflect.DeepEqual(c.in, c.empty) {
			t.Fatalf("%s decoded as %+v", b, c.empty)
		}
	}
	var zero End
	if err := DecodeJSON(Frame{Kind: KindEnd, Payload: []byte(`{}`)}, l, &zero); err != nil ||
		zero.Exit != nil || zero.Code != "" {
		t.Fatalf("an empty end got %+v and %v", zero, err)
	}
}
