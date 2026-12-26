// Package cdb implements the DJB constant database (cdb_make) format used by
// the patched Unbound filter-database directive.
package cdb

import (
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

// Writer builds a CDB file in memory and writes it on Close.
type Writer struct {
	w       interface{ Write([]byte) (int, error) }
	entries map[string][]byte
	order   []string
	closed  bool
}

func NewWriter(w interface{ Write([]byte) (int, error) }) *Writer {
	return &Writer{w: w, entries: make(map[string][]byte)}
}

func (w *Writer) Add(key, value []byte) error {
	if w.closed {
		return errors.New("cdb writer already closed")
	}
	if len(key) > 0xffffffff || len(value) > 0xffffffff {
		return errors.New("cdb key or value too large")
	}
	k := string(key)
	if _, exists := w.entries[k]; !exists {
		w.order = append(w.order, k)
	}
	v := make([]byte, len(value))
	copy(v, value)
	w.entries[k] = v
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
// the same writer collapse to the last value.
func (w *Writer) Close() error {
	if w.closed {
		return errors.New("cdb writer already closed")
	}
	w.closed = true
	keys := append([]string(nil), w.order...)
	// Build records in deterministic order.
	type rec struct {
		key   []byte
		val   []byte
		hash  uint32
		pos   uint32
		table uint32
	}
	recs := make([]rec, 0, len(keys))
	for _, k := range keys {
		kb := []byte(k)
		recs = append(recs, rec{key: kb, val: w.entries[k], hash: cdbHash(kb)})
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].hash != recs[j].hash {
			return recs[i].hash < recs[j].hash
		}
		return string(recs[i].key) < string(recs[j].key)
	})
	// Header placeholder.
	out := make([]byte, headerSize)
	pos := uint32(headerSize)
	for i := range recs {
		recs[i].pos = pos
		recs[i].table = recs[i].hash % tableCount
		recSize := uint64(8) + uint64(len(recs[i].key)) + uint64(len(recs[i].val))
		if uint64(pos)+recSize > 0xffffffff {
			return errors.New("cdb exceeds 4GiB limit")
		}
		recBuf := make([]byte, recSize)
		put32(recBuf[0:4], uint32(len(recs[i].key)))
		put32(recBuf[4:8], uint32(len(recs[i].val)))
		copy(recBuf[8:], recs[i].key)
		copy(recBuf[8+len(recs[i].key):], recs[i].val)
		out = append(out, recBuf...)
		pos += uint32(recSize)
	}
	// Group by hash table.
	buckets := make([][]rec, tableCount)
	for _, r := range recs {
		buckets[r.table] = append(buckets[r.table], r)
	}
	for t := 0; t < tableCount; t++ {
		n := len(buckets[t])
		if n == 0 {
			continue
		}
		slots := 2
		for slots < n*2 {
			slots <<= 1
		}
		tpos := pos
		table := make([]byte, slots*8)
		for _, r := range buckets[t] {
			slot := int((r.hash >> 8) % uint32(slots))
			for table[slot*8+4] != 0 || binary.LittleEndian.Uint32(table[slot*8:slot*8+4]) != 0 {
				slot = (slot + 1) % slots
			}
			put32(table[slot*8:slot*8+4], r.hash)
			put32(table[slot*8+4:slot*8+8], r.pos)
		}
		put32(out[t*8:t*8+4], tpos)
		put32(out[t*8+4:t*8+8], uint32(slots))
		out = append(out, table...)
		if uint64(pos)+uint64(slots*8) > 0xffffffff {
			return errors.New("cdb exceeds 4GiB limit")
		}
		pos += uint32(slots * 8)
	}
	_, err := w.w.Write(out)
	return err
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
			if spos != 0 {
				seen[spos] = true
			}
		}
	}
	return len(seen)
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
