// Package netdisco takes switches and routers over from a NetDisco installation: which ones there
// are, what they're called, and what it takes to read them over SNMP.
//
// It works from two files, and never asks NetDisco's database: NetDisco's configuration, and a list
// of its devices that one command writes (docs/netdisco.md). Both can come from anywhere, so there's
// a limit to everything, and nothing in them is ever run. What they say about credentials goes to
// the API's own checks and into the sealed store. It's in no message, no log and no file.
package netdisco

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

const (
	maxConfigSize  = 1 << 20
	maxDevicesSize = 16 << 20
	// maxFiles is how many entries the archive can have. Two are needed, and some programs add
	// others of their own.
	maxFiles = 20
	// maxArchiveSize leaves some room for those.
	maxArchiveSize = maxConfigSize + maxDevicesSize + 1<<20
)

const howTo = "send it both files in a tar archive, as docs/netdisco.md shows"

// readFiles returns the two files from a tar archive: the configuration, whose name ends in .yml or
// .yaml, and the devices, in a .csv.
func readFiles(in io.Reader) (config, devices []byte, err error) {
	limited := &io.LimitedReader{R: in, N: maxArchiveSize}
	archive := tar.NewReader(limited)
	for n := 0; ; n++ {
		header, err := archive.Next()
		switch {
		case errors.Is(err, io.EOF) && n == 0:
			return nil, nil, errors.New("there's nothing to read; " + howTo)
		case errors.Is(err, io.EOF):
			if config == nil || devices == nil {
				return nil, nil, errors.New("one of the two files is missing; " + howTo)
			}
			return config, devices, nil
		case limited.N <= 0 || n >= maxFiles:
			return nil, nil, errors.New("that's too much to read; " + howTo)
		case err != nil:
			return nil, nil, errors.New("this isn't a tar archive, or only a part of one; " + howTo)
		}
		name := path.Base(header.Name)
		if header.Typeflag != tar.TypeReg || strings.HasPrefix(name, "._") { // macOS adds the latter
			continue
		}
		into, limit := &devices, int64(maxDevicesSize)
		switch strings.ToLower(path.Ext(name)) {
		case ".csv":
		case ".yml", ".yaml":
			into, limit = &config, maxConfigSize
		default:
			continue
		}
		if *into != nil {
			return nil, nil, fmt.Errorf("there are two %s files; %s", path.Ext(name), howTo)
		}
		if header.Size > limit {
			return nil, nil, fmt.Errorf("the %s file is larger than %d MiB", path.Ext(name), limit>>20)
		}
		data, err := io.ReadAll(io.LimitReader(archive, limit))
		if err != nil {
			return nil, nil, errors.New("the archive ends in the middle of a file; " + howTo)
		}
		*into = append([]byte{}, data...) // not nil, even if it's empty
	}
}
