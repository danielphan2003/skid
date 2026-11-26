package management

// skid: upstream's tests in this package test upstream's Antigravity sign-in;
// agy's own tests turn the switch back on (useAgyBackend).
func init() { agyBackend = false }

func useAgyBackend(t interface{ Cleanup(func()) }) {
	agyBackend = true
	t.Cleanup(func() { agyBackend = false })
}
