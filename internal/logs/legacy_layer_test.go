package logs

import "testing"

func TestHistoricalLayerIsDirect(t *testing.T) {
	for _, tc := range []struct{ in, out int }{{0, Direct}, {1, L7}, {2, L4}, {3, Direct}, {-1, Direct}} {
		if got := NormalizeLayer(tc.in); got != tc.out {
			t.Errorf("NormalizeLayer(%d)=%d want %d", tc.in, got, tc.out)
		}
	}
}
