package db

import "testing"

// TestGradeEvidenceLevel covers the v7 deterministic finding grading (§33.3):
// bound traffic round-trips win over local evidence text; empty evidence falls
// to self-claimed. Grading only reflects what was attached at record time.
func TestGradeEvidenceLevel(t *testing.T) {
	cases := []struct {
		refs     int
		evidence string
		want     string
	}{
		{2, "curl output…", EvidenceLevelRemoteConfirmed},
		{1, "", EvidenceLevelRemoteConfirmed},
		{0, "  \n  ", EvidenceLevelSelfClaimed},
		{0, "", EvidenceLevelSelfClaimed},
		{0, "idor confirmed via bash: HTTP/1.1 200", EvidenceLevelLocalVerified},
	}
	for _, c := range cases {
		if got := GradeEvidenceLevel(c.refs, c.evidence); got != c.want {
			t.Errorf("GradeEvidenceLevel(%d,%q)=%q want %q", c.refs, c.evidence, got, c.want)
		}
	}
}
