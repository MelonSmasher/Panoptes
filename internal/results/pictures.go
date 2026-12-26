package results

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/jpeg"
	"io"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
	"github.com/melonsmasher/panoptes/internal/enroll"
)

const (
	// maxPixels is how many a screenshot has at most, in each direction.
	maxPixels = 2000
	// uploadSlack is how long after a job's last moment its uploads still work.
	uploadSlack = 15 * time.Minute
	// sweepEvery is how often to look for files that nobody refers to, and sweepAfter how old they are
	// at least. By then, nothing that's still going on could need them.
	sweepEvery = 6 * time.Hour
	sweepAfter = 24 * time.Hour
	// pictureWait is how long a result waits for a picture if that can't be taken for now, because the
	// disk is full, say. After that, it's applied without it.
	pictureWait = 15 * time.Minute
)

// pictures reports whether there's somewhere to keep them.
func (r *Results) pictures() bool { return r.cfg.Blobs != nil && r.cfg.Inbox != nil }

// hadWebPictures reports whether a job of the last day was for pictures of the device's web pages already. It isn't if
// somebody wants a scan now, if nobody got to the device, or if a web server has been found only since then.
func hadWebPictures(ctx context.Context, tx pgx.Tx, job *enrichv1.Job, now time.Time) (had bool, err error) {
	if job.GetReason() == enrichv1.JobReason_JOB_REASON_REQUESTED {
		return false, nil
	}
	if err := tx.QueryRow(ctx, `SELECT NOT coalesce(bool_or(s.first_seen > j.at), false) AND bool_or(j.at IS NOT NULL) FROM (
			SELECT max(coalesce(finished_at, issued_at)) AS at FROM enrichment_jobs WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND address_space_id = $3
				AND issued_at > $4 AND web_pictures AND (NOT recalled OR outcome = 'complete') AND outcome IS DISTINCT FROM 'refused') j
		LEFT JOIN active_services s ON s.org_id = $1 AND `+isDevice("s.device_id", "$2")+` AND s.address_space_id = $3 AND s.protocol = 'http'`,
		job.GetOrgId(), job.GetDeviceId(), job.GetAddressSpaceId(), now.Add(-screenAgain)).Scan(&had); err != nil {
		return false, fmt.Errorf("results: looking for the last pictures of web pages: %w", err)
	}
	return had, nil
}

// allowUploads puts uploads into a job. The database only gets the hashes of their secrets. It
// returns the job the way that it's kept, without the secrets.
func (r *Results) allowUploads(ctx context.Context, tx pgx.Tx, job *enrichv1.Job, now time.Time) (*enrichv1.Job, error) {
	if !r.pictures() || !job.GetProfile().GetIdentify() {
		return job, nil
	}
	had, err := hadWebPictures(ctx, tx, job, now)
	if err != nil {
		return nil, err
	}
	pages := r.cfg.Pictures
	if had {
		pages = 0
	}
	for range pages {
		u, err := newUpload(ctx, tx, job)
		if err != nil {
			return nil, err
		}
		job.Uploads = append(job.Uploads, u)
	}
	kept := proto.CloneOf(job)
	for _, u := range kept.GetUploads() {
		u.Secret = ""
	}
	for _, s := range kept.GetScreens() {
		s.Upload.Secret = ""
	}
	for _, c := range kept.GetCameras() {
		c.Upload.Secret = ""
	}
	return kept, nil
}

// newUpload lets a job store one picture.
func newUpload(ctx context.Context, tx pgx.Tx, job *enrichv1.Job) (*enrichv1.Upload, error) {
	until := job.GetStartBefore().AsTime().Add(job.GetProfile().GetTimeLimit().AsDuration() + uploadSlack)
	secret, hash := enroll.NewUploadSecret()
	u := &enrichv1.Upload{UploadId: db.NewID(), Secret: secret, MaxBytes: contract.MaxUploadBytes}
	if _, err := tx.Exec(ctx, `INSERT INTO enrichment_uploads (org_id, upload_id, job_id, secret_hash, max_bytes, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		job.GetOrgId(), u.GetUploadId(), job.GetJobId(), hash, u.GetMaxBytes(), until); err != nil {
		return nil, fmt.Errorf("results: allowing an upload: %w", err)
	}
	return u, nil
}

// collect takes the screenshots that a result refers to from the inbox into the store, once it has
// made sure that the result can be used, and that each is a picture and was meant for this job. A
// service keeps nothing of one that isn't there: whatever else the result says still counts. The
// error is a refusal if the result can't be used. Any other means that it should come again.
func (r *Results) collect(ctx context.Context, res *contract.Result) error {
	var again error
	var tried []blob.Key
	for _, t := range res.GetTargets() {
		for _, s := range t.GetServices() {
			shot := s.GetScreenshot()
			if shot == nil {
				continue
			}
			if len(tried) == 0 {
				// Without the lock on the job: files can take a while.
				if err := r.check(ctx, res); err != nil {
					return err
				}
			}
			k := blob.Key{OrgID: res.OrgID, ID: shot.GetUploadId()}
			tried = append(tried, k)
			err := errNoPicture
			if r.pictures() {
				err = r.takePicture(ctx, res.OrgID, res.GetJobId(), shot)
			}
			switch {
			case err == nil:
				r.unlucky.forget(k)
			case ctx.Err() != nil:
				return ctx.Err()
			case !isGone(err) && r.unlucky.since(k, r.cfg.Now()) < pictureWait:
				// The others are tried all the same, so that they don't wait one after another.
				again = errors.Join(again, fmt.Errorf("results: taking a screenshot: %w", err))
			default:
				r.log.WarnContext(ctx, "left out a screenshot", "job", res.GetJobId(), "upload", shot.GetUploadId(), "error", err)
				s.Screenshot = nil
			}
		}
	}
	if again == nil {
		r.unlucky.forget(tried...)
	}
	return again
}

// unlucky has the pictures that couldn't be taken, and since when. It's only in memory: if it's lost, or
// another process has the result next, that one waits for a bit longer.
type unlucky struct {
	mu    sync.Mutex
	first map[blob.Key]time.Time
}

// since returns for how long a picture has had bad luck. If that begins now, it's zero.
func (u *unlucky) since(key blob.Key, now time.Time) time.Duration {
	u.mu.Lock()
	defer u.mu.Unlock()
	for k, at := range u.first {
		if now.Sub(at) > 4*pictureWait { // another process had it in the end
			delete(u.first, k)
		}
	}
	if u.first == nil {
		u.first = map[blob.Key]time.Time{}
	}
	if _, ok := u.first[key]; !ok {
		u.first[key] = now
	}
	return now.Sub(u.first[key])
}

func (u *unlucky) forget(keys ...blob.Key) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, k := range keys {
		delete(u.first, k)
	}
}

var (
	errNoPicture = errors.New("there's no such upload")
	// errOther happens when a job was done twice, and both have used the same upload.
	errOther = errors.New("the upload has another picture than the one in the result")
	errBad   = errors.New("it can't be used")
)

// isGone reports whether an error is a final answer: there's no such picture, and there won't be. All
// others can be over the next time.
func isGone(err error) bool {
	return errors.Is(err, errNoPicture) || errors.Is(err, errOther) || errors.Is(err, errBad) || errors.Is(err, blob.ErrNotFound)
}

// takePicture takes the picture of a result out of the inbox. An upload has only one, and it's the
// first that's taken. The words in a result belong to its own picture, so it can't have another.
func (r *Results) takePicture(ctx context.Context, org, job string, shot *enrichv1.Screenshot) error {
	k := blob.Key{OrgID: org, ID: shot.GetUploadId()}
	// While this has the lock, no other result of the job gets at the upload, and an upload that comes
	// in now waits until it can tell that it's too late.
	return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		var taken bool
		err := tx.QueryRow(ctx, `SELECT taken_at IS NOT NULL FROM enrichment_uploads WHERE org_id = $1 AND upload_id = $2 AND job_id = $3 FOR UPDATE`,
			org, k.ID, job).Scan(&taken)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoPicture
		}
		if err != nil {
			return err
		}
		// A result can come more than once. The picture may also have been taken halfway, by a process
		// that didn't get to write that down.
		b, err := readFile(ctx, r.cfg.Blobs, k)
		if err != nil && !errors.Is(err, blob.ErrNotFound) {
			return err
		}
		there := err == nil && probe.Hash(b) == shot.GetHash()
		switch {
		case there:
		case taken && err == nil:
			return errOther
		case taken:
			return err
		default:
			b, err := readPicture(ctx, r.cfg.Inbox, k)
			switch {
			case errors.Is(err, errBad):
				return errors.Join(err, r.cfg.Inbox.Delete(ctx, k))
			case errors.Is(err, blob.ErrNotFound):
				return errNoPicture
			case err != nil:
				return err
			case probe.Hash(b) != shot.GetHash():
				return errOther // it stays, for the result that it belongs to
			}
			if _, err := r.cfg.Blobs.Put(ctx, k, bytes.NewReader(b), contract.MaxUploadBytes); err != nil {
				return err
			}
		}
		// Also if it was taken before: from now on, it stays for as long as it takes to apply the result.
		if _, err := tx.Exec(ctx, `UPDATE enrichment_uploads SET taken_at = $3 WHERE org_id = $1 AND upload_id = $2`, org, k.ID, r.cfg.Now()); err != nil {
			return err
		}
		return r.cfg.Inbox.Delete(ctx, k)
	})
}

func readFile(ctx context.Context, from blob.Store, k blob.Key) ([]byte, error) {
	f, err := from.Open(ctx, k)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if f.Size() > contract.MaxUploadBytes {
		return nil, fmt.Errorf("%w: %w", errBad, blob.ErrTooBig)
	}
	return io.ReadAll(io.LimitReader(f, contract.MaxUploadBytes))
}

// readPicture reads a file that anybody could have written, and makes sure that all of it is a JPEG.
// If it isn't, the error is errBad.
func readPicture(ctx context.Context, from blob.Store, k blob.Key) ([]byte, error) {
	b, err := readFile(ctx, from, k)
	if err != nil {
		return nil, err
	}
	c, err := jpeg.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%w: it isn't a JPEG: %w", errBad, err)
	}
	if c.Width < 1 || c.Height < 1 || c.Width > maxPixels || c.Height > maxPixels {
		return nil, fmt.Errorf("%w: it has %d x %d pixels", errBad, c.Width, c.Height)
	}
	if _, err := jpeg.Decode(bytes.NewReader(b)); err != nil {
		return nil, fmt.Errorf("%w: it isn't a JPEG: %w", errBad, err)
	}
	return b, nil
}

// forgetUploads removes the uploads that can't be used any more and that no service has a picture
// from, and their files.
func (r *Results) forgetUploads(ctx context.Context, now time.Time) error {
	if !r.pictures() {
		return nil
	}
	for {
		n := 0
		// The locks keep results away from an upload that's about to go. One that has just been taken
		// stays for a while, since its result may still have to be applied. And one that has arrived stays
		// for as long as its job, since the result may still be waiting on the bus.
		err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
			rows, _ := tx.Query(ctx, `
				SELECT u.org_id, u.upload_id FROM enrichment_uploads u WHERE u.expires_at < $1 AND (u.taken_at < $2 OR u.taken_at IS NULL AND (u.uploaded_at IS NULL OR u.expires_at < $3))
					AND NOT EXISTS (SELECT FROM active_services s WHERE s.org_id = u.org_id AND s.screenshot_id = u.upload_id)
					AND NOT EXISTS (SELECT FROM web_pages p WHERE p.org_id = u.org_id AND p.screenshot_id = u.upload_id)
					AND NOT EXISTS (SELECT FROM web_pages p WHERE p.org_id = u.org_id AND p.before_shot_id = u.upload_id)
					AND NOT EXISTS (SELECT FROM web_pages p WHERE p.org_id = u.org_id AND p.other_shot_id = u.upload_id)
					AND NOT EXISTS (SELECT FROM enrichment_runs r WHERE r.org_id=u.org_id AND r.pages IS NOT NULL
						AND r.pages @> jsonb_build_array(jsonb_build_object('Shot',u.upload_id)))
				ORDER BY u.expires_at LIMIT 500 FOR UPDATE SKIP LOCKED`, now, now.Add(-time.Hour), now.Add(-jobsKept))
			keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[blob.Key])
			if err != nil {
				return fmt.Errorf("results: looking for old uploads: %w", err)
			}
			n = len(keys)
			for _, k := range keys {
				// The files first: if this fails halfway, the row still knows of them.
				if err := errors.Join(r.cfg.Inbox.Delete(ctx, k), r.cfg.Blobs.Delete(ctx, k)); err != nil {
					return fmt.Errorf("results: removing a screenshot: %w", err)
				}
				if _, err := tx.Exec(ctx, `DELETE FROM enrichment_uploads WHERE org_id = $1 AND upload_id = $2`, k.OrgID, k.ID); err != nil {
					return fmt.Errorf("results: forgetting an upload: %w", err)
				}
			}
			return nil
		})
		if err != nil || n < 500 {
			return err
		}
	}
}

// sweep removes files that the database knows nothing of, such as after it was restored from a
// backup, and those in the inbox that came when their upload had been taken.
func (r *Results) sweep(ctx context.Context, now time.Time) error {
	if !r.pictures() {
		return nil
	}
	before := now.Add(-sweepAfter)
	for _, store := range []blob.Store{r.cfg.Inbox, r.cfg.Blobs} {
		if err := store.Each(ctx, before, func(k blob.Key) error {
			var known bool
			if err := r.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM enrichment_uploads WHERE org_id = $1 AND upload_id = $2 AND (taken_at IS NULL OR $3))`,
				k.OrgID, k.ID, store == r.cfg.Blobs).Scan(&known); err != nil || known {
				return err
			}
			return store.Delete(ctx, k)
		}); err != nil {
			return fmt.Errorf("results: sweeping screenshots: %w", err)
		}
	}
	return nil
}
