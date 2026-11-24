package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/leeclarkuk/Lift/internal/findings"
)

// SARIF 2.1.0, the subset code-scanning tools such as GitHub's read.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	RelatedLocations    []sarifLocation   `json:"relatedLocations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	BaselineState       string            `json:"baselineState,omitempty"`
	Suppressions        []sarifSupp       `json:"suppressions,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	ID               *int           `json:"id,omitempty"`
	PhysicalLocation *sarifPhysical `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogical `json:"logicalLocations,omitempty"`
	Message          *sarifText     `json:"message,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogical struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type sarifSupp struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

// Unlocated counts findings with no manifest location, which SARIF output
// leaves out.
func (r *Report) Unlocated() int {
	n := 0
	for _, f := range r.Findings {
		if len(f.Locations) == 0 {
			n++
		}
	}
	return n
}

// FingerprintKey names Lift's fingerprint in SARIF partialFingerprints.
const FingerprintKey = "liftFingerprint/v1"

// sarifLevel maps severities onto SARIF's three levels.
func sarifLevel(s findings.Severity) string {
	switch {
	case s >= findings.High:
		return "error"
	case s == findings.Medium:
		return "warning"
	}
	return "note"
}

// securitySeverity is the CVSS-style score GitHub uses to rank alerts.
func securitySeverity(s findings.Severity) string {
	switch s {
	case findings.Critical:
		return "9.5"
	case findings.High:
		return "8.0"
	case findings.Medium:
		return "5.5"
	case findings.Low:
		return "3.0"
	}
	return "0.0"
}

func ruleHelp(r Rule) sarifText {
	text, md := r.Description, r.Description
	if r.Remediation != "" {
		text += "\n\nRemediation: " + r.Remediation
		md += "\n\n**Remediation:** " + r.Remediation
	}
	return sarifText{Text: strings.TrimSpace(text), Markdown: strings.TrimSpace(md)}
}

func location(l findings.Location) sarifLocation {
	loc := sarifLocation{
		PhysicalLocation: &sarifPhysical{ArtifactLocation: sarifArtifact{URI: fileURI(l.File)}},
		LogicalLocations: []sarifLogical{{Name: l.Object, Kind: "resource"}},
	}
	if l.Line > 0 {
		loc.PhysicalLocation.Region = &sarifRegion{StartLine: l.Line}
	}
	return loc
}

func writeSARIF(w io.Writer, r *Report) error {
	driver := sarifDriver{Name: "Lift", InformationURI: "https://github.com/leeclarkuk/Lift", Version: r.Version, Rules: []sarifRule{}}
	index := map[string]int{}
	addRule := func(ru Rule) {
		if _, ok := index[ru.ID]; ok {
			return
		}
		index[ru.ID] = len(driver.Rules)
		tagList := []string{"security", "kubernetes", "rbac"}
		if ru.Category != "" {
			tagList = append(tagList, ru.Category)
		}
		desc := ru.Description
		if desc == "" {
			desc = ru.Title
		}
		driver.Rules = append(driver.Rules, sarifRule{
			ID: ru.ID, Name: ru.Title,
			ShortDescription:     sarifText{Text: ru.Title},
			FullDescription:      sarifText{Text: desc},
			Help:                 ruleHelp(Rule{Description: desc, Remediation: ru.Remediation}),
			DefaultConfiguration: sarifConfig{Level: sarifLevel(ru.Severity)},
			Properties: map[string]any{
				"tags": tagList, "security-severity": securitySeverity(ru.Severity), "precision": "high",
			},
		})
	}
	for _, ru := range r.Rules {
		addRule(ru)
	}

	results := []sarifResult{}
	for _, f := range r.Findings {
		// Code scanning rejects a whole upload if any result lacks a
		// location; findings with none (input from stdin) are left out.
		// See Unlocated.
		if len(f.Locations) == 0 {
			continue
		}
		// A finding from a rule not listed (shouldn't happen) still needs
		// a rule entry for ruleIndex.
		addRule(Rule{ID: f.RuleID, Title: f.Title, Severity: f.Severity, Category: f.Category,
			Description: f.Description, Remediation: f.Remediation})

		msg := fmt.Sprintf("%s: %s", f.Title, f.Target)
		if f.Namespace != "" {
			msg += " in namespace " + f.Namespace
		}
		if len(f.Paths) > 0 {
			msg += " (" + f.Paths[0] + ")"
		}
		res := sarifResult{
			RuleID: f.RuleID, RuleIndex: index[f.RuleID], Level: sarifLevel(f.Severity),
			Message:             sarifText{Text: msg},
			PartialFingerprints: map[string]string{FingerprintKey: f.Fingerprint},
			Properties: map[string]any{
				"severity": f.Severity.String(), "target": f.Target, "scope": scope(f),
				"escalated": f.Escalated,
			},
		}
		if len(f.Paths) > 0 {
			res.Properties["paths"] = f.Paths
		}
		if len(f.Workloads) > 0 {
			res.Properties["workloads"] = f.Workloads
		}
		for i, l := range f.Locations {
			loc := location(l)
			if i == 0 {
				res.Locations = append(res.Locations, loc)
				continue
			}
			id := i
			loc.ID = &id
			loc.Message = &sarifText{Text: l.Object}
			res.RelatedLocations = append(res.RelatedLocations, loc)
		}
		if f.New != nil {
			res.BaselineState = "unchanged"
			if *f.New {
				res.BaselineState = "new"
			}
		}
		if f.Suppressed != nil {
			res.Suppressions = []sarifSupp{{Kind: "external", Status: "accepted", Justification: f.Suppressed.Reason}}
		}
		results = append(results, res)
	}

	return writeJSON(w, sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	})
}
