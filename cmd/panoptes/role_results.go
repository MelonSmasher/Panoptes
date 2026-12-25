package main

import (
	"errors"
	"net/netip"

	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/results"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// This role decides when workers look at devices, and keeps what they find. Its settings, apart
// from those for the database and NATS:
//
//	ENRICH_EVERY  how often a device is looked at (default 24h)
//	ENRICH_NEVER  addresses and ranges that no worker is to touch, such as Panoptes's own,
//	              separated by commas. The exclusions of the ranges count as well.
//	CERT_WARNING  how long before a certificate expires there's an alert about it (default 336h)
//	HISTORY_KEPT  how long history stays
//	BLOB_DIR      a directory to keep screenshots in, which the api reads too
//	UPLOAD_DIR    the one that the role enrollment puts them into. Without both, there are none.
//	SCREENSHOTS   how many there are of a device at most (default 3)
func init() {
	registry.Register(roles.Role{
		Name:    "results",
		Summary: "schedules enrichment, and keeps what workers find out about devices",
		Setup: func(env *roles.Env) (roles.RunFunc, error) {
			pool, dbErr := env.DB()
			nc, natsErr := env.NATS()
			if err := errors.Join(dbErr, natsErr); err != nil {
				return nil, err
			}
			s := env.Settings
			cfg := results.Config{Every: s.Duration("ENRICH_EVERY", 0), HistoryKept: s.Duration("HISTORY_KEPT", 0), CertWarning: s.Duration("CERT_WARNING", 0), Pictures: s.Int("SCREENSHOTS", 0), Screens: s.On("VNC_PICTURES"), Cameras: s.On("CAMERA_PICTURES")}
			for name, store := range map[string]*blob.Store{blob.Setting: &cfg.Blobs, blob.InboxSetting: &cfg.Inbox} {
				if dir := s.String(name, ""); dir != "" {
					d, err := blob.NewDisk(dir, 0)
					if err != nil {
						return nil, err
					}
					*store = d
				}
			}
			if (cfg.Blobs == nil) != (cfg.Inbox == nil) {
				return nil, errors.New(roles.EnvPrefix + blob.Setting + " and " + roles.EnvPrefix + blob.InboxSetting + " go together")
			}
			for _, item := range s.List("ENRICH_NEVER") {
				p, err := netip.ParsePrefix(item)
				if ip, ipErr := netip.ParseAddr(item); ipErr == nil {
					p, err = netip.PrefixFrom(ip, ip.BitLen()), nil
				}
				if err != nil {
					return nil, errors.New(roles.EnvPrefix + "ENRICH_NEVER has something in it that's no address or range")
				}
				cfg.Never = append(cfg.Never, p.Masked())
			}
			r, err := results.New(pool, nc, cfg, env.Log)
			if err != nil {
				return nil, err
			}
			return r.Run, nil
		},
	})
}
