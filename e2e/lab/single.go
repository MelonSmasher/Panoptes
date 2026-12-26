package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// Made-up credentials for the lab's single-device SNMP agents. Unique strings make it easy to
// verify that they never appear in any container log, database column, or API response.
const (
	singleV3User      = "single-lab-ro"
	singleV3Auth      = "single-lab-auth-pass-9482"
	singleV3Priv      = "single-lab-priv-pass-7391"
	singleV2Community = "single-lab-v2c-comm-6149"
)

// singleAgent plays one made-up printer, battery backup, storage box, or replacement host over SNMP.
type singleAgent struct {
	kind  string
	agent *snmptest.Agent
	hits  atomic.Int64

	mu    sync.Mutex
	mode  string
	ticks uint32
	conn  *net.UDPConn
}

func newSingleAgent(kind string) (*singleAgent, error) {
	var opts snmptest.Options
	switch kind {
	case "printer":
		opts = snmptest.Options{
			EngineID: append([]byte{0x80, 0x00, 0x7e, 0xd9, 0x04}, "lab-printer-01"...),
			Users: []snmptest.User{{
				Name:           singleV3User,
				Auth:           snmptest.SHA256,
				AuthPassphrase: singleV3Auth,
				Priv:           snmptest.AES128,
				PrivPassphrase: singleV3Priv,
			}},
		}
	case "ups":
		opts = snmptest.Options{
			EngineID: append([]byte{0x80, 0x00, 0x7e, 0xd9, 0x04}, "lab-ups-01"...),
			Users: []snmptest.User{{
				Name:           singleV3User,
				Auth:           snmptest.SHA256,
				AuthPassphrase: singleV3Auth,
				Priv:           snmptest.AES128,
				PrivPassphrase: singleV3Priv,
			}},
		}
	case "storage":
		opts = snmptest.Options{
			Community: singleV2Community,
		}
	case "newcomer":
		// A distinct host with a different SNMPv3 engine taking over an old address.
		opts = snmptest.Options{
			EngineID: append([]byte{0x80, 0x00, 0x7e, 0xd9, 0x04}, "lab-newcomer-99"...),
			Users: []snmptest.User{{
				Name:           singleV3User,
				Auth:           snmptest.SHA256,
				AuthPassphrase: singleV3Auth,
				Priv:           snmptest.AES128,
				PrivPassphrase: singleV3Priv,
			}},
		}
	default:
		return nil, fmt.Errorf("unknown single-agent kind %q (want printer, ups, storage, or newcomer)", kind)
	}
	sa := &singleAgent{
		kind:  kind,
		agent: snmptest.NewAgent(opts),
		mode:  "initial",
		ticks: 100_000, // ~16 minutes in centiseconds
	}
	sa.updateView()
	return sa, nil
}

func (sa *singleAgent) setMode(mode string) error {
	sa.mu.Lock()
	defer sa.mu.Unlock()
	switch sa.kind {
	case "ups":
		if mode != "mains" && mode != "battery" {
			return fmt.Errorf("ups mode must be mains or battery, not %q", mode)
		}
	case "printer":
		if mode != "initial" && mode != "refilled" && mode != "after-restart" {
			return fmt.Errorf("printer mode must be initial, refilled, or after-restart, not %q", mode)
		}
	case "storage":
		if mode != "initial" {
			return fmt.Errorf("storage mode must be initial, not %q", mode)
		}
	default:
		return fmt.Errorf("host %q has no switchable modes", sa.kind)
	}
	sa.mode = mode
	sa.ticks += 6_000 // +60s uptime so continuity stays monotonic
	sa.updateView()
	return nil
}

func (sa *singleAgent) updateView() {
	v := snmptest.NewView()
	// sysUpTime (1.3.6.1.2.1.1.3.0) and hrSystemUptime (1.3.6.1.2.1.25.1.1.0).
	v.Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(sa.ticks))
	v.Set("1.3.6.1.2.1.25.1.1.0", snmptest.Ticks(sa.ticks+50_000))

	switch sa.kind {
	case "printer":
		blackLevel := int64(42)
		impressions := uint32(12345)
		switch sa.mode {
		case "refilled":
			blackLevel = 95
			impressions = 12400
		case "after-restart":
			blackLevel = 88
			impressions = 12500
		}
		// prtGeneralSerialNumber (index 1)
		v.Set("1.3.6.1.2.1.43.5.1.1.17.1", snmptest.Str("LAB-PRT-001"))
		// prtMarkerColorantTable (index 1.1 = black, 1.2 = cyan)
		v.Row("1.3.6.1.2.1.43.12.1.1", "1.1", snmptest.Columns{2: snmptest.Int(1), 4: snmptest.Str("black")})
		v.Row("1.3.6.1.2.1.43.12.1.1", "1.2", snmptest.Columns{2: snmptest.Int(1), 4: snmptest.Str("cyan")})
		// prtMarkerSuppliesTable (class=3 supplyThatIsConsumed, type=3 toner, unit=19 percent)
		v.Row("1.3.6.1.2.1.43.11.1.1", "1.1", snmptest.Columns{
			2: snmptest.Int(1), 3: snmptest.Int(1), 4: snmptest.Int(3), 5: snmptest.Int(3),
			6: snmptest.Str("Black Toner"), 7: snmptest.Int(19), 8: snmptest.Int(100), 9: snmptest.Int(blackLevel),
		})
		v.Row("1.3.6.1.2.1.43.11.1.1", "1.2", snmptest.Columns{
			2: snmptest.Int(1), 3: snmptest.Int(2), 4: snmptest.Int(3), 5: snmptest.Int(3),
			6: snmptest.Str("Cyan Toner"), 7: snmptest.Int(19), 8: snmptest.Int(100), 9: snmptest.Int(12),
		})
		// prtMarkerTable (counterUnit=7 impressions)
		v.Row("1.3.6.1.2.1.43.10.2.1", "1.1", snmptest.Columns{
			3: snmptest.Int(7), 4: snmptest.Counter(impressions),
		})
	case "ups":
		if sa.mode == "battery" {
			v.Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(5))   // battery
			v.Set("1.3.6.1.2.1.33.1.2.1.0", snmptest.Int(2))   // batteryNormal
			v.Set("1.3.6.1.2.1.33.1.2.2.0", snmptest.Int(120)) // 2 minutes on battery
			v.Set("1.3.6.1.2.1.33.1.2.3.0", snmptest.Int(18))  // 18 minutes left
			v.Set("1.3.6.1.2.1.33.1.2.4.0", snmptest.Int(74))  // 74% charge
		} else {
			v.Set("1.3.6.1.2.1.33.1.4.1.0", snmptest.Int(3))   // normal (mains)
			v.Set("1.3.6.1.2.1.33.1.2.1.0", snmptest.Int(2))   // batteryNormal
			v.Set("1.3.6.1.2.1.33.1.2.2.0", snmptest.Int(0))   // 0 seconds on battery
			v.Set("1.3.6.1.2.1.33.1.2.3.0", snmptest.Int(45))  // 45 minutes left
			v.Set("1.3.6.1.2.1.33.1.2.4.0", snmptest.Int(100)) // 100% charge
		}
	case "storage":
		// hrStorageTable: 1 = fixed disk (/volume1, 45% full), 2 = physical RAM (62% used).
		v.Row("1.3.6.1.2.1.25.2.3.1", "1", snmptest.Columns{
			1: snmptest.Int(1),
			2: snmptest.OID("1.3.6.1.2.1.25.2.1.4"), // hrStorageFixedDisk
			3: snmptest.Str("/volume1"),
			4: snmptest.Int(4096),
			5: snmptest.Int(1000000),
			6: snmptest.Int(450000),
		})
		v.Row("1.3.6.1.2.1.25.2.3.1", "2", snmptest.Columns{
			1: snmptest.Int(2),
			2: snmptest.OID("1.3.6.1.2.1.25.2.1.2"), // hrStorageRam
			3: snmptest.Str("Physical memory"),
			4: snmptest.Int(1024),
			5: snmptest.Int(16777216),
			6: snmptest.Int(10401874),
		})
	case "newcomer":
		v.Set("1.3.6.1.2.1.43.5.1.1.17.1", snmptest.Str("WRONG-HOST-999"))
	}
	sa.agent.SetViews(map[string]*snmptest.View{"": v})
}

func (sa *singleAgent) listen(at netip.Addr) error {
	sa.mu.Lock()
	defer sa.mu.Unlock()
	if sa.conn != nil {
		_ = sa.conn.Close()
		sa.conn = nil
	}
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(at, 161)))
	if err != nil {
		return err
	}
	sa.conn = conn
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			sa.hits.Add(1)
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			go func(from *net.UDPAddr, pkt []byte) {
				c := sa.agent.Dial()
				defer func() { _ = c.Close() }()
				if _, err := c.Write(pkt); err != nil {
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				resp := make([]byte, 65535)
				rn, err := c.Read(resp)
				if err == nil && rn > 0 {
					_, _ = conn.WriteToUDP(resp[:rn], from)
				}
			}(from, pkt)
		}
	}()
	return nil
}

func (sa *singleAgent) close() {
	sa.mu.Lock()
	defer sa.mu.Unlock()
	if sa.conn != nil {
		_ = sa.conn.Close()
		sa.conn = nil
	}
}

func (sa *singleAgent) run(ctx context.Context, at netip.Addr) error {
	if err := sa.listen(at); err != nil {
		return err
	}
	defer sa.close()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			sa.mu.Lock()
			sa.ticks += 200
			sa.updateView()
			sa.mu.Unlock()
		}
	}
}
