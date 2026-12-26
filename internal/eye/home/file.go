package home

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// kept is what it remembers over a restart. There's no login in it.
type kept struct {
	Owner    string  `json:"owner"`
	Networks []Known `json:"networks,omitempty"`
	// Through are the interfaces that each device was read through while the eye was at home, by its ID. See Keeper.unmarked.
	Through map[string][]string `json:"through,omitempty"`
	// Looks is how those of them that no network is known on looked when the eye was last certainly at home, by their names. See looksOf.
	Looks map[string]string `json:"looks,omitempty"`
}

func (k *Keeper) load() kept {
	none := kept{Owner: k.o.Owner}
	if k.o.File == "" {
		return none
	}
	raw, err := os.ReadFile(k.o.File)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			k.o.Log.Error("couldn't read which networks are the eye's own; it goes by its config alone", "error", err)
		}
		return none
	}
	var got kept
	if err := json.Unmarshal(raw, &got); err != nil {
		k.o.Log.Error("couldn't read which networks are the eye's own; it goes by its config alone", "error", err)
		return none
	}
	if got.Owner != k.o.Owner {
		return none
	}
	return got
}

// save writes it down. k.mu is held.
func (k *Keeper) save() {
	if k.o.File == "" {
		return
	}
	raw, err := json.Marshal(k.kept)
	if err == nil {
		err = replace(k.o.File, raw)
	}
	if err != nil {
		k.o.Log.Error("couldn't write down which networks are the eye's own", "error", err)
	}
}

// replace writes a file so that there's either the old or the new one, also if the power fails.
func replace(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // unless it has its name by then
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
