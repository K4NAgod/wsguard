package main

import (
	"slices"
	"strings"
)

// clientEndpoint is a comment in a server's [Interface] section: the Endpoint
// that its clients use.
const clientEndpoint = "# ClientEndpoint"

// confFile is the text of a configuration file, by line. Edits keep everything
// else, comments too.
type confFile []string

func newConfFile(text string) confFile {
	text = strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n")
	return strings.Split(strings.TrimRight(text, "\n"), "\n")
}

func (c confFile) String() string { return strings.Join(c, "\n") + "\n" }

// split returns a line's key, in lower case, and value. Comments have none.
func split(line string) (key, value string) {
	line = strings.TrimSpace(line)
	if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), clientEndpoint) {
		return strings.ToLower(clientEndpoint), strings.TrimSpace(v)
	}
	line, _, _ = strings.Cut(line, "#")
	k, v, _ := strings.Cut(line, "=")
	return strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
}

// headers returns the line numbers of the sections with the given name.
func (c confFile) headers(name string) (out []int) {
	for i, l := range c {
		if k, _ := split(l); k == name {
			out = append(out, i)
		}
	}
	return out
}

func (c confFile) iface() int   { return c.headers("[interface]")[0] }
func (c confFile) peers() []int { return c.headers("[peer]") }

// lead returns where the comments directly above a header start.
func (c confFile) lead(header int) int {
	for header > 0 && strings.HasPrefix(strings.TrimSpace(c[header-1]), "#") {
		if k, _ := split(c[header-1]); k != "" {
			break
		}
		header--
	}
	return header
}

// end returns where the section that starts at header ends.
func (c confFile) end(header int) int {
	for i := header + 1; i < len(c); i++ {
		if strings.HasPrefix(strings.TrimSpace(c[i]), "[") {
			return c.lead(i)
		}
	}
	return len(c)
}

// title returns the comment directly above a header.
func (c confFile) title(header int) string {
	if c.lead(header) == header {
		return ""
	}
	return strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(c[header-1]), "#"))
}

// get returns the value of a key in the section at header.
func (c confFile) get(header int, key string) string {
	var values []string
	for _, l := range c[header+1 : c.end(header)] {
		if k, v := split(l); k == strings.ToLower(key) {
			values = append(values, v)
		}
	}
	return strings.Join(values, ", ")
}

// set returns the file with a key changed, added, or, if value is empty, removed.
func (c confFile) set(header int, key, value string) confFile {
	end := c.end(header)
	out := slices.Clone(c[:header+1])
	done := value == ""
	last := header + 1 // after the last line that is not blank
	for _, l := range c[header+1 : end] {
		if k, _ := split(l); k == strings.ToLower(key) {
			if done {
				continue
			}
			l, done = key+" = "+value, true
		}
		out = append(out, l)
		if strings.TrimSpace(l) != "" {
			last = len(out)
		}
	}
	if !done {
		out = slices.Insert(out, last, key+" = "+value)
	}
	return append(out, c[end:]...)
}

// remove returns the file without the section at header.
func (c confFile) remove(header int) confFile {
	return append(slices.Clone(c[:c.lead(header)]), c[c.end(header):]...)
}
