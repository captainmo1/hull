//go:build !amd64 && !arm64

package security

// Other architectures have no syscall table in hull yet; Filter refuses,
// and `hull run` needs --seccomp unconfined there.
const auditArch = 0
const x32Bit = 0

var syscallNumbers = map[string]uint32{}
