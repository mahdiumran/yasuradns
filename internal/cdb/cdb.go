// Package cdb implements the DJB constant database (cdb_make) format used by
// the patched Unbound filter-database directive.
package cdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	headerSize = 2048
	tableCount = 256
)

// Writer builds a CDB file and writes it on Close. Keys/values live in one
// arena plus a 20-byte record each, so ~10M-key blocklists stay a few hundred
// MB instead of several GB (map + per-record allocations OOM'd 8 GB hosts).
type Writer struct {
	w      interface{ Write([]byte) (int, error) }
	arena  []byte
	recs   []wrec
	closed bool
}

type wrec struct {
	hash       uint32
	off        uint32 // into arena; key then value
	klen, vlen uint32
	seq        uint32 // insertion order, so the last duplicate wins
}

func NewWriter(w interface{ Write([]byte) (int, error) }) *Writer {
	return &Writer{w: w}
}

func (w *Writer) Add(key, value []byte) error {
	if w.closed {
		return errors.New("cdb writer already closed")
	}
	if uint64(len(w.arena))+uint64(len(key))+uint64(len(value)) > 0xffffffff || len(w.recs) >= 0xffffffff {
		return errors.New("cdb exceeds 4GiB limit")
	}
	w.recs = append(w.recs, wrec{hash: cdbHash(key), off: uint32(len(w.arena)), klen: uint32(len(key)), vlen: uint32(len(value)), seq: uint32(len(w.recs))})
	w.arena = append(w.arena, key...)
	w.arena = append(w.arena, value...)
	return nil
}

func cdbHash(key []byte) uint32 {
	h := uint32(5381)
	for _, c := range key {
		h = ((h << 5) + h) ^ uint32(c)
	}
	return h
}

func put32(b []byte, v uint32) { binary.LittleEndian.PutUint32(b, v) }

// Close writes header, data records and hash tables. Duplicate keys added to
// the same writer collapse to the last value. Records are ordered by
// (hash, key) so output is deterministic.
func (w *Writer) Close() error {
	if w.closed {
		return errors.New("cdb writer already closed")
	}
	w.closed = true
	key := func(r wrec) []byte { return w.arena[r.off : r.off+r.klen] }
	recs := w.recs
	sort.Slice(recs, func(i, j int) bool {
		a, b := recs[i], recs[j]
		if a.hash != b.hash {
			return a.hash < b.hash
		}
		if c := bytes.Compare(key(a), key(b)); c != 0 {
			return c < 0
		}
		return a.seq < b.seq
	})
	// Keep only the last insertion of each key.
	n := 0
	for i := range recs {
		if i+1 < len(recs) && recs[i+1].hash == recs[i].hash && bytes.Equal(key(recs[i+1]), key(recs[i])) {
			continue
		}
		recs[n] = recs[i]
		n++
	}
	recs = recs[:n]

	// Record positions, then per-table slot counts.
	pos := make([]uint32, len(recs))
	cur := uint64(headerSize)
	var counts [tableCount]int
	for i, r := range recs {
		pos[i] = uint32(cur)
		cur += 8 + uint64(r.klen) + uint64(r.vlen)
		if cur > 0xffffffff {
			return errors.New("cdb exceeds 4GiB limit")
		}
		counts[r.hash%tableCount]++
	}
	header := make([]byte, headerSize)
	var slotsOf [tableCount]int
	for t := 0; t < tableCount; t++ {
		if counts[t] == 0 {
			continue
		}
		slots := 2
		for slots < counts[t]*2 {
			slots <<= 1
		}
		slotsOf[t] = slots
		put32(header[t*8:t*8+4], uint32(cur))
		put32(header[t*8+4:t*8+8], uint32(slots))
		cur += uint64(slots) * 8
		if cur > 0xffffffff {
			return errors.New("cdb exceeds 4GiB limit")
		}
	}
	if _, err := w.w.Write(header); err != nil {
		return err
	}
	var rh [8]byte
	for _, r := range recs {
		put32(rh[0:4], r.klen)
		put32(rh[4:8], r.vlen)
		if _, err := w.w.Write(rh[:]); err != nil {
			return err
		}
		if _, err := w.w.Write(w.arena[r.off : r.off+r.klen+r.vlen]); err != nil {
			return err
		}
	}
	// Group record indexes by table without copying records.
	var start [tableCount + 1]int
	for t := 0; t < tableCount; t++ {
		start[t+1] = start[t] + counts[t]
	}
	idx := make([]uint32, len(recs))
	fill := start
	for i, r := range recs {
		t := r.hash % tableCount
		idx[fill[t]] = uint32(i)
		fill[t]++
	}
	for t := 0; t < tableCount; t++ {
		slots := slotsOf[t]
		if slots == 0 {
			continue
		}
		table := make([]byte, slots*8)
		for _, i := range idx[start[t]:start[t+1]] {
			r := recs[i]
			slot := int((r.hash >> 8) % uint32(slots))
			for binary.LittleEndian.Uint32(table[slot*8+4:slot*8+8]) != 0 { // record positions are never 0
				slot = (slot + 1) % slots
			}
			put32(table[slot*8:slot*8+4], r.hash)
			put32(table[slot*8+4:slot*8+8], pos[i])
		}
		if _, err := w.w.Write(table); err != nil {
			return err
		}
	}
	w.arena, w.recs = nil, nil
	return nil
}

// Reader provides O(1) lookups over a CDB file.
type Reader struct {
	data []byte
	path string
	f    *os.File
	size int64
}

func Open(path string) (*Reader, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < headerSize {
		return nil, fmt.Errorf("cdb %s: file too short (%d bytes)", path, len(b))
	}
	r := &Reader{data: b, path: path}
	if err := r.validate(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Reader) Close() error {
	if r == nil {
		return nil
	}
	var err error
	if r.f != nil {
		err = r.f.Close()
		r.f = nil
	}
	r.data = nil
	return err
}

// OpenFast opens a CDB for O(1) file-backed lookups without loading or
// walking the entire database. It validates the header structure only and is
// suitable for very large active filter databases. Full structural validation
// remains available through Open/ValidateStaged.
func OpenFast(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("cdb %s: not a regular file", path)
	}
	size := st.Size()
	if size < headerSize {
		f.Close()
		return nil, fmt.Errorf("cdb %s: file too short (%d bytes)", path, size)
	}
	header := make([]byte, headerSize)
	if _, err := f.ReadAt(header, 0); err != nil {
		f.Close()
		return nil, err
	}
	for t := 0; t < tableCount; t++ {
		off := t * 8
		pos := binary.LittleEndian.Uint32(header[off : off+4])
		slots := binary.LittleEndian.Uint32(header[off+4 : off+8])
		if slots == 0 {
			if pos != 0 && pos < headerSize {
				f.Close()
				return nil, fmt.Errorf("cdb: invalid header table %d", t)
			}
			continue
		}
		if slots&(slots-1) != 0 {
			f.Close()
			return nil, fmt.Errorf("cdb: hash table %d slot count %d not power of two", t, slots)
		}
		if pos < headerSize || uint64(pos)+uint64(slots)*8 > uint64(size) {
			f.Close()
			return nil, fmt.Errorf("cdb: hash table %d out of bounds", t)
		}
	}
	return &Reader{path: path, f: f, size: size}, nil
}

func (r *Reader) validate() error {
	size := len(r.data)
	for t := 0; t < tableCount; t++ {
		off := t * 8
		pos := binary.LittleEndian.Uint32(r.data[off : off+4])
		slots := binary.LittleEndian.Uint32(r.data[off+4 : off+8])
		if slots == 0 {
			if pos != 0 && pos < headerSize {
				return fmt.Errorf("cdb: invalid header table %d", t)
			}
			continue
		}
		if slots&(slots-1) != 0 {
			return fmt.Errorf("cdb: hash table %d slot count %d not power of two", t, slots)
		}
		if pos < headerSize || uint64(pos)+uint64(slots)*8 > uint64(size) {
			return fmt.Errorf("cdb: hash table %d out of bounds", t)
		}
		for i := uint32(0); i < slots; i++ {
			ent := int(pos) + int(i)*8
			spos := binary.LittleEndian.Uint32(r.data[ent+4 : ent+8])
			if spos == 0 {
				continue
			}
			if spos < headerSize || uint64(spos)+8 > uint64(size) {
				return fmt.Errorf("cdb: record at slot %d/%d out of bounds", t, i)
			}
			klen := binary.LittleEndian.Uint32(r.data[spos : spos+4])
			dlen := binary.LittleEndian.Uint32(r.data[spos+4 : spos+8])
			end := uint64(spos) + 8 + uint64(klen) + uint64(dlen)
			if end > uint64(size) {
				return fmt.Errorf("cdb: truncated record in table %d", t)
			}
			key := r.data[int(spos)+8 : int(spos)+8+int(klen)]
			hash := binary.LittleEndian.Uint32(r.data[ent : ent+4])
			if cdbHash(key) != hash {
				return fmt.Errorf("cdb: hash mismatch in table %d", t)
			}
		}
	}
	return nil
}

func (r *Reader) Get(key []byte) ([]byte, bool, error) {
	if r == nil || (r.f == nil && len(r.data) == 0) {
		return nil, false, errors.New("cdb reader closed")
	}
	if r.f != nil {
		return r.getFile(key)
	}
	if len(r.data) < headerSize {
		return nil, false, errors.New("cdb truncated")
	}
	h := cdbHash(key)
	off := int(h%tableCount) * 8
	pos := binary.LittleEndian.Uint32(r.data[off : off+4])
	slots := binary.LittleEndian.Uint32(r.data[off+4 : off+8])
	if pos == 0 || slots == 0 {
		return nil, false, nil
	}
	if uint64(pos)+uint64(slots)*8 > uint64(len(r.data)) {
		return nil, false, errors.New("cdb hash table out of bounds")
	}
	slot := uint32(h>>8) % slots
	for i := uint32(0); i < slots; i++ {
		idx := (slot + i) % slots
		ent := int(pos) + int(idx)*8
		sh := binary.LittleEndian.Uint32(r.data[ent : ent+4])
		spos := binary.LittleEndian.Uint32(r.data[ent+4 : ent+8])
		if spos == 0 {
			return nil, false, nil
		}
		if sh != h {
			continue
		}
		if uint64(spos)+8 > uint64(len(r.data)) {
			return nil, false, errors.New("cdb record out of bounds")
		}
		klen := binary.LittleEndian.Uint32(r.data[spos : spos+4])
		dlen := binary.LittleEndian.Uint32(r.data[spos+4 : spos+8])
		end := uint64(spos) + 8 + uint64(klen) + uint64(dlen)
		if end > uint64(len(r.data)) {
			return nil, false, errors.New("cdb record truncated")
		}
		kb := r.data[int(spos)+8 : int(spos)+8+int(klen)]
		if uint32(len(kb)) == uint32(len(key)) && string(kb) == string(key) {
			val := r.data[int(spos)+8+int(klen) : int(end)]
			cp := make([]byte, len(val))
			copy(cp, val)
			return cp, true, nil
		}
	}
	return nil, false, nil
}

func (r *Reader) readAt(off int64, n int) ([]byte, error) {
	if off < 0 || int64(n) < 0 || off+int64(n) > r.size {
		return nil, errors.New("cdb record out of bounds")
	}
	buf := make([]byte, n)
	if n == 0 {
		return buf, nil
	}
	if _, err := r.f.ReadAt(buf, off); err != nil {
		return nil, err
	}
	return buf, nil
}

func keyHashAt(data []byte) (uint32, uint32) {
	return binary.LittleEndian.Uint32(data[0:4]), binary.LittleEndian.Uint32(data[4:8])
}

func (r *Reader) getFile(key []byte) ([]byte, bool, error) {
	head, err := r.readAt(0, headerSize)
	if err != nil {
		return nil, false, err
	}
	h := cdbHash(key)
	off := int(h%tableCount) * 8
	pos, slots := keyHashAt(head[off : off+8])
	if pos == 0 || slots == 0 {
		return nil, false, nil
	}
	if uint64(pos)+uint64(slots)*8 > uint64(r.size) {
		return nil, false, errors.New("cdb hash table out of bounds")
	}
	slot := uint32(h>>8) % slots
	for i := uint32(0); i < slots; i++ {
		idx := (slot + i) % slots
		ent, eerr := r.readAt(int64(pos)+int64(idx)*8, 8)
		if eerr != nil {
			return nil, false, eerr
		}
		sh, spos := keyHashAt(ent)
		if spos == 0 {
			return nil, false, nil
		}
		if sh != h {
			continue
		}
		recHead, rerr := r.readAt(int64(spos), 8)
		if rerr != nil {
			return nil, false, rerr
		}
		klen, dlen := keyHashAt(recHead)
		if klen > 1024 || dlen > 1<<20 {
			return nil, false, errors.New("cdb record too large")
		}
		end := uint64(spos) + 8 + uint64(klen) + uint64(dlen)
		if end > uint64(r.size) {
			return nil, false, errors.New("cdb record truncated")
		}
		kb, kerr := r.readAt(int64(spos)+8, int(klen))
		if kerr != nil {
			return nil, false, kerr
		}
		if string(kb) != string(key) {
			continue
		}
		val, verr := r.readAt(int64(spos)+8+int64(klen), int(dlen))
		if verr != nil {
			return nil, false, verr
		}
		return val, true, nil
	}
	return nil, false, nil
}

// Count returns the number of records in the database.
func (r *Reader) Count() int {
	if r == nil || len(r.data) < headerSize {
		return 0
	}
	n := 0 // each record has exactly one non-empty slot; no map, so 10M-key files count cheaply
	for t := 0; t < tableCount; t++ {
		off := t * 8
		pos := binary.LittleEndian.Uint32(r.data[off : off+4])
		slots := binary.LittleEndian.Uint32(r.data[off+4 : off+8])
		if slots == 0 || uint64(pos)+uint64(slots)*8 > uint64(len(r.data)) {
			continue
		}
		for i := uint32(0); i < slots; i++ {
			ent := int(pos) + int(i)*8
			spos := binary.LittleEndian.Uint32(r.data[ent+4 : ent+8])
			if spos != 0 {
				n++
			}
		}
	}
	return n
}

// Walk visits every record until fn returns an error.
func (r *Reader) Walk(fn func(key, value []byte) error) error {
	if r == nil || len(r.data) < headerSize {
		return errors.New("cdb not open")
	}
	seen := map[uint32]bool{}
	for t := 0; t < tableCount; t++ {
		off := t * 8
		pos := binary.LittleEndian.Uint32(r.data[off : off+4])
		slots := binary.LittleEndian.Uint32(r.data[off+4 : off+8])
		if slots == 0 || uint64(pos)+uint64(slots)*8 > uint64(len(r.data)) {
			continue
		}
		for i := uint32(0); i < slots; i++ {
			ent := int(pos) + int(i)*8
			spos := binary.LittleEndian.Uint32(r.data[ent+4 : ent+8])
			if spos == 0 || seen[spos] {
				continue
			}
			seen[spos] = true
			klen := binary.LittleEndian.Uint32(r.data[spos : spos+4])
			dlen := binary.LittleEndian.Uint32(r.data[spos+4 : spos+8])
			end := uint64(spos) + 8 + uint64(klen) + uint64(dlen)
			if end > uint64(len(r.data)) {
				return errors.New("cdb record truncated")
			}
			key := r.data[int(spos)+8 : int(spos)+8+int(klen)]
			val := r.data[int(spos)+8+int(klen) : int(end)]
			if err := fn(key, val); err != nil {
				return err
			}
		}
	}
	return nil
}

// WireKey converts a DNS domain name into uncompressed wire format
// (length-prefixed labels terminated by a zero byte), lowercased.
func WireKey(domain string) ([]byte, error) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" {
		return []byte{0}, nil
	}
	labels := strings.Split(d, ".")
	if len(strings.Join(labels, "")) > 253 {
		return nil, fmt.Errorf("domain terlalu panjang: %q", domain)
	}
	out := make([]byte, 0, len(d)+2)
	for _, lab := range labels {
		if lab == "" {
			return nil, fmt.Errorf("domain tidak valid: %q", domain)
		}
		if len(lab) > 63 {
			return nil, fmt.Errorf("label domain terlalu panjang: %q", domain)
		}
		for i := 0; i < len(lab); i++ {
			c := lab[i]
			if c < 33 || c > 126 {
				return nil, fmt.Errorf("domain tidak valid: %q", domain)
			}
		}
		out = append(out, byte(len(lab)))
		out = append(out, lab...)
	}
	out = append(out, 0)
	return out, nil
}

// DomainFromWire decodes uncompressed wire-format DNS name into text form.
func DomainFromWire(wire []byte) (string, error) {
	if len(wire) == 0 {
		return "", errors.New("wire key kosong")
	}
	var labels []string
	for i := 0; i < len(wire); {
		n := int(wire[i])
		i++
		if n == 0 {
			if i != len(wire) {
				return "", errors.New("wire key has trailing bytes")
			}
			return strings.ToLower(strings.Join(labels, ".")), nil
		}
		if n > 63 || i+n > len(wire) {
			return "", errors.New("wire key label tidak valid")
		}
		labels = append(labels, string(wire[i:i+n]))
		i += n
	}
	return "", errors.New("wire key tidak terterminasi")
}

// LookupDomain performs parent-walk matching used by Unbound's filterdb.
func (r *Reader) LookupDomain(domain string) (string, []byte, bool, error) {
	d, err := WireKey(domain)
	if err != nil {
		return "", nil, false, err
	}
	for len(d) >= 1 {
		val, ok, err := r.Get(d)
		if err != nil || ok {
			match, _ := DomainFromWire(d)
			return match, val, ok, err
		}
		if d[0] == 0 {
			break
		}
		n := int(d[0])
		if n+1 >= len(d) {
			break
		}
		d = d[n+1:]
	}
	return "", nil, false, nil
}
