package compose

import (
	"os"
	"regexp"
	"slices"
	"strconv"
	"testing"
)

// formats is what each number in data-format is for, from 1 on. It's here a second time so that no two
// changes can share a number. Two branches may both take the next one, and whoever merges them by hand
// can get one of the two places wrong, but then this fails. upgrade.sh would let people return to a
// version that can't use their data.
var formats = []string{
	"every version without this file",
	"the api's curve key is in api/ of the volume nats-auth, and not in issuer/",
	"the keys that sign for eyes and workers have templates on the account",
	"there can be viewers, whom the version before would let change things",
	"columns are gone that the version before needs to take in what eyes and workers send",
	"eyes and workers have accounts of their own on the message bus. Those from before that can't be",
	"webhooks' addresses are encrypted, and the version before would send alerts to the part that isn't",
}

// checkFormat returns what's wrong with the text of data-format.
func checkFormat(text string, formats []string) (problems []string) {
	lines := regexp.MustCompile(`(?m)^#  ?([0-9]+)  (.*)$`).FindAllStringSubmatch(text, -1)
	var got []string
	for i, line := range lines {
		if line[1] != strconv.Itoa(i+1) {
			problems = append(problems, "after "+strconv.Itoa(i)+" comes "+line[1]+": "+line[2])
		}
		got = append(got, line[2])
	}
	if !slices.Equal(got, formats) {
		problems = append(problems, "the numbers aren't for what this test says")
	}
	numbers := regexp.MustCompile(`(?m)^[0-9]+$`).FindAllString(text, -1)
	if !slices.Equal(numbers, []string{strconv.Itoa(len(formats))}) {
		problems = append(problems, "the number is "+strconv.Quote(regexp.MustCompile(`(?m)^[^#].*$`).FindString(text))+", want "+strconv.Itoa(len(formats)))
	}
	return problems
}

func TestDataFormat(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("data-format")
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range checkFormat(string(b), formats) {
		t.Errorf("data-format: %s", problem)
	}

	// What comes of two branches that both took 3.
	both := []string{"a", "b", "mine", "theirs"}
	for name, text := range map[string]string{
		"both kept, with one number": "#  1  a\n#  2  b\n#  3  mine\n#  3  theirs\n3\n",
		"one of them lost":           "#  1  a\n#  2  b\n#  3  theirs\n3\n",
		"the number left behind":     "#  1  a\n#  2  b\n#  3  mine\n#  4  theirs\n3\n",
		"the other way round":        "#  1  a\n#  2  b\n#  3  theirs\n#  4  mine\n4\n",
		"two numbers":                "#  1  a\n#  2  b\n#  3  mine\n#  4  theirs\n3\n4\n",
	} {
		if len(checkFormat(text, both)) == 0 {
			t.Errorf("%s: nothing's wrong with that", name)
		}
	}
	if problems := checkFormat("#  1  a\n#  2  b\n#  3  mine\n#     goes on\n#  4  theirs\n4\n", both); len(problems) > 0 {
		t.Errorf("a good one has the problems %q", problems)
	}
}
