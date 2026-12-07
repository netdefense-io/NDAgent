package opnapi

import (
	"context"
	"encoding/json"
	"fmt"
)

// OPNsense system cron jobs (System > Settings > Cron, model OPNsense/Cron).
// addJob mints a random uuid and setJob never creates a job, so a managed job
// is told by the [nd-template:<name>] tag in its description, not by its uuid.

// CronJobFields are the job fields the agent writes and compares, in the
// model's order. Every write sends all of them: addJob fills an omitted field
// from the model's defaults, and the default of enabled is on.
var CronJobFields = []string{
	"origin", "enabled", "minutes", "hours", "days", "months", "weekdays",
	"who", "command", "parameters", "description",
}

// CronJob is one job as the device holds it, every field in OPNsense's string
// form: enabled "0"/"1", command the selected configd action, parameters one
// argument per line.
type CronJob struct {
	UUID   string
	Values map[string]string
}

// ListCronJobs reads every job: its uuid and its description.
func (c *Client) ListCronJobs(ctx context.Context) ([]CronJob, error) {
	respBody, err := c.doRequest(ctx, "POST", "/cron/settings/searchJobs", SearchRequest{})
	if err != nil {
		return nil, err
	}
	rows, err := decodeSearchRows(respBody)
	if err != nil {
		return nil, err
	}
	jobs := make([]CronJob, 0, len(rows))
	for _, row := range rows {
		uuid, _ := row["uuid"].(string)
		if uuid == "" {
			continue
		}
		desc, _ := row["description"].(string)
		jobs = append(jobs, CronJob{UUID: uuid, Values: map[string]string{"description": desc}})
	}
	return jobs, nil
}

// GetCronJob reads one job's fields. The search grid shows the command's
// label, so the values come from getJob, whose option list marks the stored
// action.
func (c *Client) GetCronJob(ctx context.Context, uuid string) (CronJob, error) {
	respBody, err := c.doRequest(ctx, "GET", "/cron/settings/getJob/"+uuid, nil)
	if err != nil {
		return CronJob{}, err
	}
	var resp struct {
		Job map[string]interface{} `json:"job"`
	}
	if err := json.Unmarshal(respBody, &resp); err != nil {
		return CronJob{}, fmt.Errorf("failed to parse cron job: %w", err)
	}
	if resp.Job == nil {
		return CronJob{}, fmt.Errorf("cron job %s: the device answered no job", uuid)
	}
	values := map[string]string{}
	for _, field := range CronJobFields {
		switch v := resp.Job[field].(type) {
		case string:
			values[field] = v
		case map[string]interface{}:
			_, selected, _ := parseOptionList(v)
			if len(selected) == 1 {
				values[field] = selected[0]
			} else {
				values[field] = ""
			}
		}
	}
	return CronJob{UUID: uuid, Values: values}, nil
}

// AddCronJob creates a job from a full body and returns the uuid OPNsense
// minted. A refusal with field validations is a *ValidationFailedError.
func (c *Client) AddCronJob(ctx context.Context, body map[string]string) (string, error) {
	respBody, err := c.doRequest(ctx, "POST", "/cron/settings/addJob", map[string]interface{}{"job": body})
	if err != nil {
		return "", err
	}
	var result SetRuleResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("failed to parse response: %w", err)
	}
	if err := cronWriteResult(result, respBody); err != nil {
		return "", err
	}
	return result.UUID, nil
}

// SetCronJob replaces an existing job's fields with a full body. For a uuid
// the device does not hold OPNsense answers "failed" with no validations.
func (c *Client) SetCronJob(ctx context.Context, uuid string, body map[string]string) error {
	respBody, err := c.doRequest(ctx, "POST", "/cron/settings/setJob/"+uuid, map[string]interface{}{"job": body})
	if err != nil {
		return err
	}
	var result SetRuleResponse
	if err := json.Unmarshal(respBody, &result); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}
	return cronWriteResult(result, respBody)
}

func cronWriteResult(result SetRuleResponse, respBody []byte) error {
	if result.Result == "saved" {
		return nil
	}
	if result.ValidationErrors.HasErrors() {
		return &ValidationFailedError{Entity: "job", Validations: result.ValidationErrors}
	}
	return fmt.Errorf("unexpected result: %s (response: %s)", result.Result, string(respBody))
}

// DeleteCronJob deletes a job by uuid.
func (c *Client) DeleteCronJob(ctx context.Context, uuid string) error {
	respBody, err := c.doRequest(ctx, "POST", "/cron/settings/delJob/"+uuid, struct{}{})
	if err != nil {
		return err
	}
	var result APIResult
	if err := json.Unmarshal(respBody, &result); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}
	if result.Result != "deleted" {
		return fmt.Errorf("unexpected result: %s", result.Result)
	}
	return nil
}

// ReconfigureCron renders the cron tab and restarts cron.
func (c *Client) ReconfigureCron(ctx context.Context) error {
	respBody, err := c.doRequest(ctx, "POST", "/cron/service/reconfigure", struct{}{})
	if err != nil {
		return fmt.Errorf("reconfigure failed: %w", err)
	}
	if err := checkApplyAnswer(respBody, "status"); err != nil {
		return fmt.Errorf("reconfigure failed: %w", err)
	}
	return nil
}
