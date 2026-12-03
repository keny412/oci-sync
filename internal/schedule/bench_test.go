// SPDX-License-Identifier: Apache-2.0

package schedule

import "testing"

// Users submit expressions, so even awkward ones must be cheap to validate.
func BenchmarkParse(b *testing.B) {
	for _, e := range []string{"17 2 * * *", "0 0 29 2 *", "0 0 29 2 1", "0 0 31 12 *", "0 0 30 2 *"} {
		b.Run(e, func(b *testing.B) {
			for b.Loop() {
				_, _ = Parse(e)
			}
		})
	}
}
