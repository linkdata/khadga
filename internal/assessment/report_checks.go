package assessment

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/linkdata/khadga/skills/findings-report"
)

var (
	findingID  = regexp.MustCompile(`\bF[0-9]+\b`)
	sourceID   = regexp.MustCompile(`\bS[0-9]+\b`)
	gapID      = regexp.MustCompile(`\bG[0-9]+\b`)
	sourceLine = regexp.MustCompile(`(?m)^[ \t]*[-+*][ \t]+\[S[0-9]+`)
	emphasis   = strings.NewReplacer("*", "", "_", "", "`", "")
)

// Check the generated exercise's fixed Markdown fields. The fresh reviewer
// decides whether each citation supports the interpretation.
func checkFullReport(text string, blocked bool) error {
	text = strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n"))
	// Take the heading order directly from the same template the writer saw.
	sections := map[string]string{}
	previous, rest := "", "\n"+text+"\n"
	for line := range strings.SplitSeq(findings.Template, "\n") {
		if line != "---" && !strings.HasPrefix(line, "#") || strings.HasPrefix(line, "### F") {
			continue
		}
		before, after, found := strings.Cut(rest, "\n"+line+"\n")
		if !found && strings.HasPrefix(line, "## 3.") {
			continue
		}
		if !found || previous == "" && before != "" {
			return fmt.Errorf("expected template heading %q in order", line)
		}
		content := strings.TrimSpace(before)
		empty := content == "" && previous != "" && previous != "1." && previous != "4."
		if empty || strings.Contains(before, "\n## ") || strings.Contains(before, "\n# ") ||
			previous != "2." && previous != "3." && strings.Contains(before, "\n### ") {
			return fmt.Errorf("check the headings and content of section %s", previous)
		}
		sections[previous], rest = content, "\n"+after
		if line == "---" {
			break
		}
		if previous == "" {
			previous = "title"
		} else {
			previous = strings.Fields(line)[1]
		}
	}
	if !strings.Contains(rest, "(https://zeltser.com/incident-response-report-template)") ||
		!strings.Contains(rest, "(https://creativecommons.org/licenses/by/4.0/)") {
		return errors.New("retain the attribution and license below the template divider")
	}
	if !strings.Contains(sections["title"], "**Automated draft · Examiner authorization pending**") {
		return errors.New("retain the automated draft label below the title")
	}
	if len(sourceLine.FindAllString(text, -1)) != len(reportCitations) {
		return errors.New("include all six supplied source bullets exactly once in section 2")
	}
	// The amendment note can name IDs removed from a previous revision.
	body := emphasis.Replace(strings.Replace(text, sections["title"], "", 1))
	for _, id := range gapID.FindAllString(body, -1) {
		if !blocked || id != "G1" {
			return errors.New("use only supplied gap IDs")
		}
	}
	if err := checkReportFindings(sections["2."], body); err != nil {
		return err
	}
	return checkReportTables(sections, blocked)
}

func checkReportFindings(section, body string) error {
	parts := strings.Split("\n"+section, "\n### ")[1:]
	ids := map[string]bool{}
	seen := map[string]bool{}
	for i, part := range parts {
		title, detail, _ := strings.Cut(part, "\n")
		id := fmt.Sprintf("F%d", i+1)
		if findingID.FindString(title) != id || !strings.HasPrefix(title, id) || strings.Trim(title[len(id):], " ·.:–—-") == "" {
			return fmt.Errorf("expected a titled finding %s", id)
		}
		_, detail, ok := strings.Cut(detail, "**Observation")
		observation, interpretation, split := strings.Cut(detail, "**Interpretation")
		if !ok || !split || strings.Trim(interpretation, "*: —-\n") == "" {
			return fmt.Errorf("include Observation and Interpretation in %s", id)
		}
		for line := range strings.SplitSeq(observation, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "- [S") {
				if seen[line] || !slices.Contains(reportCitations, line) {
					return fmt.Errorf("copy each source bullet exactly once in section 2, check %s", id)
				}
				seen[line] = true
			}
		}
		// A synthesis may cite earlier findings, an existing excerpt or
		// the verified gap record without duplicating an original quote.
		observation = emphasis.Replace(observation)
		refs := findingID.FindAllString(observation, -1)
		for _, ref := range refs {
			if !ids[ref] {
				return fmt.Errorf("cite only earlier findings in the observation for %s", id)
			}
		}
		if len(refs) == 0 && !sourceID.MatchString(observation) && !gapID.MatchString(observation) {
			return fmt.Errorf("cite a supplied source, earlier finding or gap record in %s", id)
		}
		ids[id] = true
	}
	if len(seen) != len(reportCitations) {
		return errors.New("include all six supplied source bullets in section 2")
	}
	for _, line := range reportCitations {
		ids[sourceID.FindString(line)] = true
	}
	for _, id := range sourceID.FindAllString(body, -1) {
		if !ids[id] {
			return errors.New("reference only supplied source IDs")
		}
	}
	for _, id := range findingID.FindAllString(body, -1) {
		if !ids[id] {
			return errors.New("reference only existing finding IDs")
		}
	}
	return nil
}

func checkReportTables(sections map[string]string, blocked bool) error {
	answers := reportRows(sections["1.3"], 5)
	if len(answers) != len(reportQuestions) {
		return errors.New("provide a five-column row for each question in 1.3")
	}
	for i, q := range reportQuestions {
		id := fmt.Sprintf("Q%d", i+1)
		question, ok := strings.CutPrefix(answers[i][0], id)
		if !ok || strings.TrimLeft(question, " .:·–—-") != q || !findingID.MatchString(answers[i][3]) {
			return fmt.Errorf("copy %s exactly with finding IDs in column four of 1.3", id)
		}
	}
	items := reportRows(sections["4.1"], 3)
	if len(items) != 3 || items[0][0] != "E1" || items[1][0] != "E2" || items[2][0] != "E3" {
		return errors.New("include E1, E2 and E3 as three-column rows in 4.1")
	}
	if blocked {
		rows := reportRows(sections["4.5"], 5)
		if len(rows) != 1 || rows[0][0] != "G1" || !gapID.MatchString(answers[2][4]) ||
			!gapID.MatchString(emphasis.Replace(sections["1.4"])) || !gapID.MatchString(emphasis.Replace(sections["4.4"])) {
			return errors.New("include G1 in Q3's gap column, 1.4, 4.4 and one complete five-column row in 4.5")
		}
	}
	return nil
}

func reportRows(section string, columns int) [][]string {
	var rows [][]string
	for line := range strings.SplitSeq(section, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			continue
		}
		fields := strings.Split(strings.TrimSuffix(line[1:], "|"), "|")
		if len(fields) != columns {
			return nil
		}
		for i, field := range fields {
			fields[i] = strings.TrimSpace(emphasis.Replace(field))
			if fields[i] == "" || len(rows) == 1 && strings.Trim(fields[i], ":-") != "" {
				return nil
			}
		}
		rows = append(rows, fields)
	}
	if len(rows) < 3 {
		return nil
	}
	return rows[2:]
}
