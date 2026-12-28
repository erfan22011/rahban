//go:build !unix

package backup

func noFollowFlag() int {
	return 0
}
