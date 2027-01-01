package security

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// User is who the container's command runs as.
type User struct {
	UID, GID int
	Groups   []int  // supplementary groups
	Home     string // from /etc/passwd, "" if unknown
}

// ResolveUser turns an image's User field or -u value into IDs, using
// the *container's* /etc/passwd and /etc/group, which is why it runs
// after pivot_root. The forms are Docker's:
//
//	""  or "root"     root
//	"app"             the user app, with app's primary group
//	"1000"            UID 1000; GID from passwd if 1000 is listed, else 1000
//	"app:staff"       user and group by name
//	"1000:1000"       both numeric; neither has to exist in passwd
func ResolveUser(spec, passwdPath, groupPath string) (User, error) {
	if spec == "" {
		spec = "root"
	}
	userPart, groupPart, hasGroup := strings.Cut(spec, ":")

	passwd, _ := readColonFile(passwdPath) // a rootfs without passwd is fine for numeric IDs
	groups, _ := readColonFile(groupPath)

	var u User
	found := false
	for _, f := range passwd { // name:x:uid:gid:gecos:home:shell
		if len(f) < 7 {
			continue
		}
		if f[0] == userPart || f[2] == userPart {
			uid, err1 := strconv.Atoi(f[2])
			gid, err2 := strconv.Atoi(f[3])
			if err1 != nil || err2 != nil {
				continue
			}
			u, found = User{UID: uid, GID: gid, Home: f[5]}, true
			break
		}
	}
	if !found {
		uid, err := strconv.Atoi(userPart)
		if err != nil || uid < 0 {
			return User{}, fmt.Errorf("user %q is not in the container's /etc/passwd", userPart)
		}
		u = User{UID: uid, GID: uid}
	}

	if hasGroup {
		gid := -1
		for _, f := range groups { // name:x:gid:members
			if len(f) >= 3 && (f[0] == groupPart || f[2] == groupPart) {
				gid, _ = strconv.Atoi(f[2])
				break
			}
		}
		if gid < 0 {
			n, err := strconv.Atoi(groupPart)
			if err != nil || n < 0 {
				return User{}, fmt.Errorf("group %q is not in the container's /etc/group", groupPart)
			}
			gid = n
		}
		u.GID = gid
	}

	// Supplementary groups: every group in /etc/group that lists the user
	// by name as a member.
	if found {
		name := ""
		for _, f := range passwd {
			if len(f) >= 3 && strconv.Itoa(u.UID) == f[2] {
				name = f[0]
				break
			}
		}
		for _, f := range groups {
			if len(f) < 4 {
				continue
			}
			for _, m := range strings.Split(f[3], ",") {
				if m == name {
					if gid, err := strconv.Atoi(f[2]); err == nil && gid != u.GID {
						u.Groups = append(u.Groups, gid)
					}
				}
			}
		}
	}
	return u, nil
}

func readColonFile(path string) ([][]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var rows [][]string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rows = append(rows, strings.Split(line, ":"))
	}
	return rows, sc.Err()
}
