package identity

// Whose is whose, among these devices. The first one has the MAC.
func (p Poll) Whose(m MAC, who, answers Device) (Whose, int) {
	st := newState(who.Org)
	st.addDevice(&answers)
	st.addDevice(&who)
	p.answering = p.answers()
	return p.whose(st, m, &who)
}
