package artifacts

// CheckLineageFreshness runs the freshness part of VerifyLineage on its own,
// so a test can reach the cases the earlier parts would refuse first.
func CheckLineageFreshness(entries []LineageEntry) error {
	return verifyLineageFreshness(entries)
}

// CheckLineageAcceptances runs the acceptances part of VerifyLineage on its
// own.
func CheckLineageAcceptances(entries []LineageEntry) error {
	return verifyLineageAcceptances(entries)
}
