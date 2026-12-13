package config

import "fmt"

// guardParse runs one step of the config parse (read or decode) and turns a
// panic raised inside the parsing libraries into an ordinary error. A config
// file is operator-supplied text; a malformed one must end in the documented
// "defaults plus an error the caller discloses" path, never in a crashed dsd.
func guardParse(step func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("config parser panicked: %v", r)
		}
	}()
	return step()
}
