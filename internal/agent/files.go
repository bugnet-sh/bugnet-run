package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/bugnet-sh/bugnet-run/agentwire"
)

const (
	// maxListDirs bounds the directories one list reads, as the router's own walk does
	maxListDirs = 1000
	// listBatch is how many names a list reads from a directory at a time
	listBatch = 1024
	// listOverhead is room in the end for what wraps the entries
	listOverhead = 64
	// maxLinks is how many symlinks a realpath follows, the kernel's own limit
	maxLinks = 40
	// tempTries bounds the names tried for one temporary file
	tempTries = 100
	// maxName is the longest name Linux filesystems take
	maxName = 255
)

// maxEndJSON is the biggest end the host's helper decodes
var maxEndJSON = agentwire.DefaultLimits().MaxJSON

// errHostGone means a frame could not reach the host, so no end can either
var errHostGone = errors.New("agent: the host is gone")

/* Paths */

// sandboxPath cleans p into an absolute sandbox path, a relative one starting at home
func sandboxPath(p string) (string, error) {
	switch {
	case p == "":
		return "", invalid("the call names no path")
	case strings.IndexByte(p, 0) >= 0:
		return "", invalid("the path holds NUL")
	}
	if !path.IsAbs(p) {
		p = path.Join(home, p)
	}
	p = path.Clean(p)
	if len(p) > maxPath {
		return "", invalid("a path of %d bytes", len(p))
	}
	return p, nil
}

// resolve returns the sandbox path a call names and the file it maps to under the root
func (a *call) resolve(p string) (string, string, error) {
	sp, err := sandboxPath(p)
	if err != nil {
		return "", "", err
	}
	return sp, a.root.Path(sp), nil
}

// entryOf describes p from info, whose mode carries the type bits fs.FileMode has
func entryOf(p string, info fs.FileInfo) agentwire.Entry {
	return agentwire.Entry{
		Path: p, Size: info.Size(), IsDir: info.IsDir(), Regular: info.Mode().IsRegular(),
		Mode: uint32(info.Mode()), ModUnixNano: info.ModTime().UnixNano(),
	}
}

/* Stat and realpath */

// stat describes a path with lstat, so a final symlink is the link itself
func (a *call) stat(req agentwire.Request) {
	p, host, err := a.resolve(req.Path)
	if err != nil {
		a.fail(err, false)
		return
	}
	info, err := os.Lstat(host)
	if err != nil {
		a.fail(err, false)
		return
	}
	e := entryOf(p, info)
	_ = a.end(agentwire.End{Entry: &e})
}

// realpath resolves a path as realpath -m does, missing parts taken as written
func (a *call) realpath(req agentwire.Request) {
	p := req.Path
	switch {
	case p == "":
		a.fail(invalid("the call names no path"), false)
		return
	case strings.IndexByte(p, 0) >= 0:
		a.fail(invalid("the path holds NUL"), false)
		return
	case !path.IsAbs(p):
		p = home + "/" + p
	}
	got, err := a.resolveLinks(p)
	if err == nil && (len(got) > maxPath || !utf8.ValidString(got)) {
		err = invalid("%q resolves to a path the wire cannot carry", req.Path)
	}
	if err != nil {
		a.fail(err, false)
		return
	}
	_ = a.end(agentwire.End{Path: got})
}

// resolveLinks walks p one name at a time, so a .. after a symlink leaves the link's target
func (a *call) resolveLinks(p string) (string, error) {
	rest := strings.Split(p, "/")
	done := "/"
	links := 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			done = path.Dir(done)
			continue
		}
		next := path.Join(done, name)
		info, err := os.Lstat(a.root.Path(next))
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			done = next
			continue
		case err != nil:
			return "", err
		case info.Mode()&fs.ModeSymlink == 0:
			done = next
			continue
		}
		if links++; links > maxLinks {
			return "", invalid("%s passes %d symlinks", p, maxLinks)
		}
		target, err := os.Readlink(a.root.Path(next))
		if err != nil {
			return "", err
		}
		if path.IsAbs(target) {
			done = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return done, nil
}

/* Reads */

// read sends up to length bytes at offset, then an end saying whether they reach the end of file
func (a *call) read(req agentwire.Request) {
	p, host, err := a.resolve(req.Path)
	if err == nil && (req.Offset < 0 || req.Length < 0) {
		err = invalid("a read of %d bytes at %d", req.Length, req.Offset)
	}
	if err != nil {
		a.fail(err, false)
		return
	}
	f, info, err := openRegular(host, p, 0)
	if err != nil {
		a.fail(err, false)
		return
	}
	defer func() { _ = f.Close() }()
	sent, eof, err := a.sendFile(f, req.Offset, req.Length)
	switch {
	case errors.Is(err, errHostGone):
		return
	case err != nil:
		a.fail(err, false)
		return
	}
	_ = a.end(agentwire.End{EOF: eof || req.Offset+sent >= info.Size()})
}

// openRead sends the entry at open, exactly the bytes from offset to that size, then a closing end
func (a *call) openRead(req agentwire.Request) {
	p, host, err := a.resolve(req.Path)
	if err == nil && req.Offset < 0 {
		err = invalid("offset %d", req.Offset)
	}
	if err != nil {
		a.fail(err, false)
		return
	}
	f, info, err := openRegular(host, p, syscall.O_NOFOLLOW)
	if err == nil && req.Offset > info.Size() {
		_ = f.Close()
		err = invalid("offset %d is past a file of %d bytes", req.Offset, info.Size())
	}
	if err != nil {
		a.fail(err, false)
		return
	}
	defer func() { _ = f.Close() }()
	e := entryOf(p, info)
	if a.end(agentwire.End{Entry: &e}) != nil {
		return
	}
	left := info.Size() - req.Offset
	sent, _, err := a.sendFile(f, req.Offset, left)
	switch {
	case errors.Is(err, errHostGone):
	case err != nil || sent < left:
		// No padding stands in for bytes the file lost after the open
		_ = a.end(agentwire.End{Code: agentwire.CodeInternal})
	default:
		_ = a.end(agentwire.End{EOF: true})
	}
}

// openRegular opens a regular file without waiting on a FIFO and refuses any other kind
func openRegular(host, p string, flags int) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(host, os.O_RDONLY|syscall.O_NONBLOCK|flags, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = invalid("%s is not a regular file", p)
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// sendFile sends up to n bytes of f from off in data frames and reports whether it met the end
func (a *call) sendFile(f *os.File, off, n int64) (int64, bool, error) {
	buf := make([]byte, min(n, maxChunk))
	var sent int64
	for sent < n {
		k, err := f.ReadAt(buf[:min(n-sent, maxChunk)], off+sent)
		if k > 0 {
			if a.send.frame(agentwire.KindData, buf[:k]) != nil {
				return sent, false, errHostGone
			}
			sent += int64(k)
		}
		if errors.Is(err, io.EOF) {
			return sent, true, nil
		}
		if err != nil {
			return sent, false, err
		}
	}
	return sent, false, nil
}

/* Writes */

// write fills a temporary file beside the path and renames it over it, open_write on the commit
func (a *call) write(req agentwire.Request, explicit bool) {
	p, host, err := a.resolve(req.Path)
	var want []byte
	if err == nil {
		want, err = checkWrite(req, p)
	}
	if err == nil {
		err = os.MkdirAll(filepath.Dir(host), 0o755)
	}
	var u *upload
	if err == nil {
		u, err = newUpload(host)
	}
	if err != nil {
		a.refuse(err, true)
		return
	}
	defer u.discard()

	rd := a.hostReader()
	h := sha256.New()
	for got := int64(0); got < req.Size; {
		f, err := rd.Next()
		if err != nil {
			a.cut(u, err)
			return
		}
		if f.Kind != agentwire.KindData || int64(len(f.Payload)) > req.Size-got {
			a.reject(u, f.Kind, invalid("a %q frame of %d bytes after %d of %d", f.Kind,
				len(f.Payload), got, req.Size))
			return
		}
		if _, err := u.f.Write(f.Payload); err != nil {
			u.discard()
			a.refuse(err, true)
			return
		}
		h.Write(f.Payload)
		got += int64(len(f.Payload))
	}
	if explicit {
		f, err := rd.Next()
		if err != nil {
			a.cut(u, err)
			return
		}
		if err := checkCommit(f); err != nil {
			a.reject(u, f.Kind, err)
			return
		}
	}
	if want != nil && !bytes.Equal(h.Sum(nil), want) {
		u.discard()
		a.fail(invalid("the bytes do not match their SHA-256"), true)
		return
	}
	info, err := u.finish(host, fs.FileMode(req.Mode))
	if err != nil {
		a.fail(err, true)
		return
	}
	if !explicit {
		_ = a.end(agentwire.End{})
		return
	}
	e := entryOf(p, info)
	_ = a.end(agentwire.End{Entry: &e})
}

// checkWrite refuses a write that names no file, a negative size or a mode past 0777
func checkWrite(req agentwire.Request, p string) ([]byte, error) {
	switch {
	case p == "/":
		return nil, invalid("the path names no file")
	case req.Size < 0:
		return nil, invalid("size %d", req.Size)
	case req.Mode&^0o777 != 0:
		return nil, invalid("mode %#o is not permission bits", req.Mode)
	case req.SHA256 == "":
		return nil, nil
	}
	want, err := hex.DecodeString(req.SHA256)
	if err != nil || len(want) != sha256.Size {
		return nil, invalid("sha256 %q", req.SHA256)
	}
	return want, nil
}

// checkCommit takes only the empty end an open_write commits with
func checkCommit(f agentwire.Frame) error {
	if f.Kind != agentwire.KindEnd {
		return invalid("a %q frame after the last byte", f.Kind)
	}
	var e agentwire.End
	if err := agentwire.DecodeJSON(f, agentwire.DefaultLimits(), &e); err != nil {
		return invalid("commit %v", err)
	}
	if e.Code != "" || e.Exit != nil || e.EOF || e.Entry != nil || e.Entries != nil ||
		e.Truncated || e.Path != "" {
		return invalid("a commit carries fields")
	}
	return nil
}

// reject ends a write on a frame it cannot take, dropping later frames unless that was an end
func (a *call) reject(u *upload, k agentwire.Kind, err error) {
	u.discard()
	if k == agentwire.KindEnd {
		a.fail(err, true)
		return
	}
	a.refuse(err, true)
}

// cut ends a write whose host stream failed, answering only a frame the agent could not take
func (a *call) cut(u *upload, err error) {
	u.discard()
	for _, refused := range []error{agentwire.ErrTooLarge, agentwire.ErrUnknownKind,
		agentwire.ErrFlood} {
		if errors.Is(err, refused) {
			a.refuse(invalid("%v", err), true)
			return
		}
	}
}

// upload is the temporary file a write fills
type upload struct {
	f    *os.File
	temp string
	done bool
}

func newUpload(target string) (*upload, error) {
	for range tempTries {
		temp := filepath.Join(filepath.Dir(target), tempName(filepath.Base(target)))
		f, err := os.OpenFile(temp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return &upload{f: f, temp: temp}, nil
	}
	return nil, fmt.Errorf("no free temporary name beside %s", target)
}

// tempName is a hidden name beside base, base cut so the name fits in maxName bytes
func tempName(base string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	tail := ".bugnet-" + hex.EncodeToString(b) + ".part"
	if room := maxName - 1 - len(tail); len(base) > room {
		cut := room
		for cut > 0 && !utf8.RuneStart(base[cut]) {
			cut--
		}
		base = base[:cut]
	}
	return "." + base + tail
}

// discard closes and removes the temporary file unless finish moved it
func (u *upload) discard() {
	if u.done {
		return
	}
	u.done = true
	_ = u.f.Close()
	_ = os.Remove(u.temp)
}

// finish syncs the file, sets mode exactly and renames it over target
func (u *upload) finish(target string, mode fs.FileMode) (fs.FileInfo, error) {
	err := u.f.Sync()
	if err == nil {
		err = u.f.Chmod(mode)
	}
	var info fs.FileInfo
	if err == nil {
		info, err = u.f.Stat()
	}
	if cerr := u.f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(u.temp, target)
	}
	u.done = true
	if err != nil {
		_ = os.Remove(u.temp)
		return nil, err
	}
	return info, nil
}

/* Lists */

// list walks a directory breadth first down to depth levels, without following symlinks
func (a *call) list(req agentwire.Request) {
	p, host, err := a.resolve(req.Path)
	switch {
	case err != nil:
	case req.Depth < 1:
		err = invalid("depth %d", req.Depth)
	case req.Limit < 0:
		err = invalid("limit %d", req.Limit)
	}
	var info fs.FileInfo
	if err == nil {
		info, err = os.Stat(host)
	}
	if err == nil && !info.IsDir() {
		err = invalid("%s is not a directory", p)
	}
	if err != nil {
		a.fail(err, false)
		return
	}
	l := &listing{limit: req.Limit, bytes: listOverhead, depth: req.Depth}
	if err := l.walk(p, host); err != nil {
		a.fail(err, false)
		return
	}
	_ = a.end(agentwire.End{Entries: l.entries, Truncated: l.truncated})
}

// listing gathers entries until the caller's limit or the room in one end runs out
type listing struct {
	entries   []agentwire.Entry
	truncated bool
	limit     int
	depth     int
	bytes     int
}

// dirAt is a directory the walk still has to read
type dirAt struct {
	p, host string
	level   int
}

func (l *listing) walk(p, host string) error {
	queue := []dirAt{{p: p, host: host, level: 1}}
	for read := 0; len(queue) > 0; read++ {
		if read == maxListDirs {
			l.truncated = true
			return nil
		}
		d := queue[0]
		queue = queue[1:]
		subs, more, err := l.readDir(d)
		if err != nil {
			if read == 0 {
				return err
			}
			// A directory below the top that cannot be opened leaves the listing incomplete
			l.truncated = true
		}
		queue = append(queue, subs...)
		if !more {
			return nil
		}
	}
	return nil
}

// readDir adds a directory's entries and returns those to descend into, false once full
func (l *listing) readDir(d dirAt) ([]dirAt, bool, error) {
	f, err := os.Open(d.host)
	if err != nil {
		return nil, true, err
	}
	defer func() { _ = f.Close() }()
	var subs []dirAt
	for {
		batch, err := f.ReadDir(listBatch)
		slices.SortFunc(batch, func(x, y fs.DirEntry) int {
			return strings.Compare(x.Name(), y.Name())
		})
		for _, de := range batch {
			p := path.Join(d.p, de.Name())
			// A name the wire would mangle or cut is left out, and the listing says so
			if !utf8.ValidString(de.Name()) || len(p) > maxPath {
				l.truncated = true
				continue
			}
			info, ierr := de.Info()
			if ierr != nil {
				continue
			}
			if !l.add(entryOf(p, info)) {
				return subs, false, nil
			}
			if info.IsDir() && d.level < l.depth {
				subs = append(subs, dirAt{p: p, host: filepath.Join(d.host, de.Name()),
					level: d.level + 1})
			}
		}
		if err != nil {
			// A read that fails before the end keeps what came and says the listing is cut
			if !errors.Is(err, io.EOF) {
				l.truncated = true
			}
			return subs, true, nil
		}
	}
}

// add keeps e and reports whether the listing has room for another entry
func (l *listing) add(e agentwire.Entry) bool {
	if l.limit > 0 && len(l.entries) >= l.limit {
		l.truncated = true
		return false
	}
	b, err := json.Marshal(e, json.OmitZeroStructFields(true))
	if err != nil {
		l.truncated = true
		return true
	}
	if l.bytes+len(b)+1 > maxEndJSON {
		l.truncated = true
		return false
	}
	l.entries = append(l.entries, e)
	l.bytes += len(b) + 1
	return true
}
