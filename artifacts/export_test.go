package artifacts

// CheckLineageFreshness runs the freshness part of VerifyLineage on its own,
// so a test can reach the cases the earlier parts would refuse first.
func CheckLineageFreshness(entries []LineageEntry) error {
	err := verifyLineageFreshness(entries)
	if err != nil {
		return err
	}

	return nil
}
