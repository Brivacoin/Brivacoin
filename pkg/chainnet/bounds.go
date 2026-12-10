package chainnet

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// A byte limit alone does not bound typed JSON heap expansion: thousands of
// tiny empty objects could allocate large Assignment or Block slices. This
// streaming preflight bounds shape before the typed decoder allocates them.
func boundedJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	tokens := 0
	var value func(int) error
	value = func(depth int) error {
		if depth > 24 || tokens > 250000 {
			return errors.New("ledger JSON complexity limit")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		tokens++
		if s, ok := t.(string); ok && len(s) > 4096 {
			return errors.New("ledger JSON string limit")
		}
		if delim, ok := t.(json.Delim); ok {
			switch delim {
			case '[':
				count := 0
				for d.More() {
					count++
					if count > 16384 {
						return errors.New("ledger JSON array limit")
					}
					if err = value(depth + 1); err != nil {
						return err
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return errors.New("invalid JSON array")
				}
			case '{':
				keys := map[string]bool{}
				for d.More() {
					key, e := d.Token()
					if e != nil {
						return e
					}
					name, ok := key.(string)
					if !ok || len(name) > 128 || len(keys) >= 64 || keys[name] {
						return errors.New("duplicate or excessive ledger JSON fields")
					}
					keys[name] = true
					tokens++
					if err = value(depth + 1); err != nil {
						return err
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return errors.New("invalid JSON object")
				}
			default:
				return errors.New("invalid JSON delimiter")
			}
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing ledger JSON value")
	}
	return nil
}
