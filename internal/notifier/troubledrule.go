package notifier

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// maxNamed is how many rules a message names. It counts the others.
const maxNamed = 5

// troubledRules returns the alert rules that don't work, or do again. It's nil if an event is about something else.
func troubledRules(ev *eventsv1.Event) []*eventsv1.TroubledRule {
	if f := ev.GetRuleFailing(); f != nil {
		return f.GetRules()
	}
	return ev.GetRuleWorksAgain().GetRules()
}

// tellOfRules tells each channel once, of those rules whose alerts it gets, at whatever sites: nobody knows what they would find.
// Rules whose alerts nobody gets are for those who hear of Panoptes itself.
func (n *Notifier) tellOfRules(ctx context.Context, tx pgx.Tx, ev *eventsv1.Event) error {
	type message struct {
		to      *channel.Channel
		trigger alert.Trigger
		rules   []*eventsv1.TroubledRule
	}
	var all []*message
	byChannel := map[string]*message{}
	add := func(subs []*subscriber, trigger alert.Trigger, rules ...*eventsv1.TroubledRule) {
		for _, sub := range subs {
			m := byChannel[sub.channel.ID]
			if m == nil {
				m = &message{to: sub.channel, trigger: trigger}
				byChannel[sub.channel.ID], all = m, append(all, m)
			}
			m.rules = append(m.rules, rules...)
		}
	}
	rules := troubledRules(ev)
	var nobodys []*eventsv1.TroubledRule
	for _, r := range rules {
		trigger := alert.ForRule(r.GetRuleId())
		subs, err := subscribers(ctx, tx, ev.GetOrgId(), trigger)
		if err != nil {
			return err
		}
		if len(subs) == 0 {
			nobodys = append(nobodys, r)
		}
		add(subs, trigger, r)
	}
	if len(nobodys) > 0 {
		subs, err := subscribers(ctx, tx, ev.GetOrgId(), alert.EyeOffline)
		if err != nil {
			return err
		}
		add(subs, alert.EyeOffline, nobodys...)
	}
	for _, m := range all {
		its := proto.CloneOf(ev)
		// A retry has the same ID even if the channel now follows a different set of rules.
		its.EventId += "-" + m.to.ID
		if len(m.rules) < len(rules) {
			if f := its.GetRuleFailing(); f != nil {
				f.Rules = m.rules
			} else {
				its.GetRuleWorksAgain().Rules = m.rules
			}
		}
		what, _, err := n.describe(ctx, tx, its, m.trigger)
		if err != nil {
			return err
		}
		if err := n.queue(ctx, tx, ev.GetOrgId(), m.to, what); err != nil {
			return err
		}
	}
	return nil
}

// queue sends an alert to a channel, unless it has had it. If there have been very many, it goes into a summary.
func (n *Notifier) queue(ctx context.Context, tx pgx.Tx, orgID string, to *channel.Channel, what *alert.Event) error {
	seen, stormy, err := n.recent(ctx, tx, orgID, to.ID, what)
	switch {
	case err != nil || seen:
		return err
	case stormy:
		return n.addToDigest(ctx, tx, orgID, to.ID, alert.Storm, what)
	}
	return channel.Queue(ctx, tx, orgID, &alert.Alert{ID: what.ID, Type: alert.Single, CreatedAt: n.cfg.Now().UTC(), Title: what.Title, Event: what}, to)
}

// aboutTroubledRules describes alert rules that don't work, or do again.
func (n *Notifier) aboutTroubledRules(ev *eventsv1.Event, what *alert.Event) {
	const minute = "2006-01-02 15:04 MST"
	rules, failing := troubledRules(ev), ev.GetRuleFailing() != nil
	if len(rules) == 0 {
		return
	}
	fact := func(label string, value ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: alert.Say(value...)})
	}
	one := rules[0]
	switch name := alert.From(one.GetRuleName()); {
	case failing && len(rules) == 1:
		what.Title = alert.Say("An alert rule has stopped working: ", name)
	case failing:
		what.Title = alert.Say(fmt.Sprintf("%d alert rules have stopped working", len(rules)))
	case len(rules) == 1:
		what.Title = alert.Say("An alert rule works again: ", name)
	default:
		what.Title = alert.Say(fmt.Sprintf("%d alert rules work again", len(rules)))
	}
	unchanged := false
	var details []map[string]any
	for i, r := range rules {
		about := map[string]any{"id": r.GetRuleId(), "name": r.GetRuleName(), "since": r.GetSince().AsTime().UTC()}
		says := "has failed at least since "
		at := r.GetSince().AsTime()
		switch {
		case !failing:
			says, unchanged = "had failed at least since ", unchanged || !r.GetChanged()
		case r.GetLastWorked() != nil:
			says, at = "last worked ", r.GetLastWorked().AsTime()
			about["last_worked"] = at.UTC()
		}
		if failing {
			about["problem"] = r.GetProblem()
		}
		details = append(details, about)
		if i < maxNamed {
			fact("Rule", alert.From(r.GetRuleName()), ", "+says+at.UTC().Format(minute))
		}
	}
	if more := len(rules) - maxNamed; more > 0 {
		fact("And others", fmt.Sprintf("%d more", more))
	}
	if failing {
		n.whyRulesFail(rules, fact)
	} else if unchanged {
		fact("What it means", "whatever began to match in the meantime is told now")
	}
	what.Details["rules"], what.Details["state"] = details, "rule_works_again"
	if failing {
		what.Details["state"] = "rule_failing"
	}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/monitor/rules"
		if len(rules) == 1 {
			what.URL += "#" + one.GetRuleId()
		}
	}
}

// whyRulesFail says each reason once, and each thing to do about it.
func (n *Notifier) whyRulesFail(rules []*eventsv1.TroubledRule, fact func(label string, value ...any)) {
	count, helped := map[string]int{}, map[string]bool{}
	var problems, helps []string
	for _, r := range rules {
		if count[r.GetProblem()]++; count[r.GetProblem()] == 1 {
			problems = append(problems, r.GetProblem())
		}
		if h := r.GetHelp(); !helped[h] {
			helped[h], helps = true, append(helps, h)
		}
	}
	for i, p := range problems {
		if i == maxNamed {
			fact("Why", fmt.Sprintf("%d other reasons. The page about the rules has them", len(problems)-i))
			break
		}
		if value := alert.From(p); len(problems) > 1 { // a part of the search can be in there
			fact("Why", fmt.Sprintf("%d of them: ", count[p]), value)
		} else {
			fact("Why", value)
		}
	}
	if len(rules) == 1 {
		fact("What's at stake", "nobody hears of what it would find")
	} else {
		fact("What's at stake", "nobody hears of what they would find")
	}
	fact("What to do", strings.Join(helps, ". Or "))
}
