//go:build integration

package eye

import (
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/eye/home"
)

// RecognizeForTest applies a delivered config to a simulated host through the eye's normal config path.
func RecognizeForTest(k *home.Keeper, cfg *enrollv1.EyeConfig) {
	(&service{home: k}).recognize(cfg)
}
