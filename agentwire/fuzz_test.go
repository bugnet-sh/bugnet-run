package agentwire

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"testing"
)

// fuzzLimits holds the real caps and caps small enough for short inputs to pass
var fuzzLimits = []Limits{DefaultLimits(), {MaxFrame: 64, MaxJSON: 32, FramesPerSecond: 16}}

// readerErrors are the only errors a Reader over a byte slice may end with
var readerErrors = []error{io.EOF, io.ErrUnexpectedEOF, ErrTooLarge, ErrUnknownKind, ErrFlood}

func FuzzReader(f *testing.F) {
	var stream bytes.Buffer
	for _, fr := range []Frame{
		{Kind: KindReq, Payload: []byte(`{"call":"exec","argv":["sh","-c","echo hi"]}`)},
		{Kind: KindOut, Payload: []byte("hi\n")},
		{Kind: KindData, Payload: []byte{0, 1, 2, 3}},
		{Kind: KindEnd, Payload: []byte(`{"exit":0,"entries":[{"Path":"/a","Size":1}]}`)},
		{Kind: KindEnd},
	} {
		if err := WriteFrame(&stream, fr); err != nil {
			f.Fatal(err)
		}
	}
	f.Add([]byte{})
	f.Add(stream.Bytes())
	f.Add(header(KindOut, 1<<20+1))
	f.Add(header(KindData, 1<<32-1))
	f.Add(append(header(KindOut, 100), make([]byte, 40)...))
	f.Add(append(header('z', 1), 'x'))
	f.Add(emptyFrames(KindOut, 20))
	f.Add(append(header(KindReq, 40), bytes.Repeat([]byte(" "), 40)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, l := range fuzzLimits {
			checkStream(t, data, l)
		}
	})
}

// checkStream reads data to its end and checks every frame and the error it ends with
func checkStream(t *testing.T, data []byte, l Limits) {
	t.Helper()
	frames := make([]Frame, 0, len(data)/5+1)
	src := &counting{r: bytes.NewReader(data)}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	r := NewReader(src, l)
	var err error
	for range len(data)/5 + 2 {
		var fr Frame
		if fr, err = r.Next(); err != nil {
			break
		}
		frames = append(frames, fr)
	}
	runtime.ReadMemStats(&after)

	if err == nil {
		t.Fatalf("%d frames from %d bytes and no end", len(frames), len(data))
	}
	if !isOneOf(err, readerErrors) {
		t.Fatalf("ended with %v, not a named error", err)
	}
	if _, again := r.Next(); again != err {
		t.Fatalf("ended with %v, then %v", err, again)
	}
	if grew, most := after.TotalAlloc-before.TotalAlloc, uint64(l.MaxFrame+len(data)+64<<10); grew >
		most {
		t.Fatalf("allocated %d bytes for %d input bytes, over %d", grew, len(data), most)
	}

	var again bytes.Buffer
	for _, fr := range frames {
		if len(fr.Payload) > l.MaxFrame || cap(fr.Payload) > l.MaxFrame {
			t.Fatalf("a frame of %d bytes and capacity %d passed MaxFrame %d", len(fr.Payload),
				cap(fr.Payload), l.MaxFrame)
		}
		if werr := WriteFrame(&again, fr); werr != nil {
			t.Fatalf("a frame the reader returned does not write back: %v", werr)
		}
		if fr.Kind == KindReq {
			jsonErr(t, DecodeJSON(fr, l, &Request{}), fr, l)
		}
		if fr.Kind == KindEnd {
			jsonErr(t, DecodeJSON(fr, l, &End{}), fr, l)
		}
	}
	if !bytes.Equal(again.Bytes(), data[:again.Len()]) {
		t.Fatal("the frames written back differ from the input they came from")
	}
	if err == io.EOF && (again.Len() != len(data) || src.n != len(data)) {
		t.Fatalf("io.EOF after %d of %d bytes", again.Len(), len(data))
	}
}

// jsonErr checks that DecodeJSON refuses an oversize body by its cap
func jsonErr(t *testing.T, err error, fr Frame, l Limits) {
	t.Helper()
	if len(fr.Payload) > l.MaxJSON && !errors.Is(err, ErrJSONTooLarge) {
		t.Fatalf("a JSON body of %d bytes over %d got %v", len(fr.Payload), l.MaxJSON, err)
	}
}

func isOneOf(err error, named []error) bool {
	for _, n := range named {
		if errors.Is(err, n) {
			return true
		}
	}
	return false
}
