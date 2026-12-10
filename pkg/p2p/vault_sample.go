package p2p

func (n *Node) SampleReservation(challenge [32]byte) (uint64, []byte) {
	if n == nil || n.vault == nil {
		return 0, nil
	}
	return n.vault.SampleReservation(challenge)
}
