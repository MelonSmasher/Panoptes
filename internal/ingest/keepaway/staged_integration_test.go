//go:build integration

package keepaway

import "testing"

func TestIntegrationNewerBackupBelongsToOneReplay(t *testing.T) {
	t.Parallel()
	const current = "11111111-1111-1111-1111-111111111111"
	for _, suffix := range []string{"", "-22222222-2222-2222-2222-222222222222", "-" + current} {
		t.Run("backup"+suffix, func(t *testing.T) {
			t.Parallel()
			f := File{Dir: t.TempDir()}
			live, back := installed(t), installed(t)
			backup := live.now()
			live.do(`INSERT INTO enrichment_settings (org_id, device_id, off) VALUES ('acme','d-less',true)`)
			stage := f.next()
			stage.ending += suffix
			live.sync(stage)
			back.put(backup)
			back.do(`UPDATE restores SET replay_id = '` + current + `'`)
			back.bring(f, back.now())
			want := "0"
			if suffix == "-"+current {
				want = "1"
			}
			back.check("only the current restore's limits", `SELECT count(*)::text FROM enrichment_settings WHERE device_id='d-less' AND off`, want)
		})
	}
}
