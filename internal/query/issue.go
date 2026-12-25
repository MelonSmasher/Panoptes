package query

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// A Span is a stretch of the query text, in bytes, from Start up to but not including End.
type Span struct{ Start, End int }

// UTF16 converts the span to UTF-16 offsets, which is how a browser counts.
func (s Span) UTF16(text string) Span {
	return Span{utf16Offset(text, s.Start), utf16Offset(text, s.End)}
}

func utf16Offset(text string, bytes int) int {
	n := 0
	for i, r := range text {
		if i >= bytes {
			break
		}
		n++
		if r > 0xFFFF {
			n++
		}
	}
	return n
}

// A Code identifies a kind of problem. Codes are stable; messages may change.
type Code string

// The kinds of problem a query can have.
const (
	CodeSyntax        Code = "syntax"
	CodeUnknownFilter Code = "unknown_filter"
	CodeDropped       Code = "dropped_filter"
	CodeNotAvailable  Code = "not_available"
	CodeBadValue      Code = "bad_value"
	CodeNoComparison  Code = "no_comparison"
	CodeMixedList     Code = "mixed_list"
	CodeNegatedGroup  Code = "negated_group"
	CodeNothingToFind Code = "nothing_to_find"
	CodeNoEffect      Code = "no_effect"
	CodeNotAFacet     Code = "not_a_facet"
	CodeTooComplex    Code = "too_complex"

	// Warnings.
	CodeLooksLikeOperator Code = "looks_like_operator"
	CodeWildcard          Code = "wildcard"
	CodeNeverMatches      Code = "never_matches"
)

// An Issue is one problem with a query, and where it is.
type Issue struct {
	Code    Code
	Message string
	// Hint suggests a fix, when there is one.
	Hint string
	Span Span
}

func (i Issue) String() string {
	s := fmt.Sprintf("%d-%d %s: %s", i.Span.Start, i.Span.End, i.Code, i.Message)
	if i.Hint != "" {
		s += " (" + i.Hint + ")"
	}
	return s
}

// issuesError joins issues into one error, or returns nil if there are none.
func issuesError(issues []Issue) error {
	if len(issues) == 0 {
		return nil
	}
	var b strings.Builder
	for i, is := range issues {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(is.Message)
	}
	return errors.New(b.String())
}

// brief shortens text from the query for use in a message.
func brief(s string) string {
	const most = 40
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	n := 0
	for i := range s {
		if n == most {
			return s[:i] + "…"
		}
		n++
	}
	return s
}
