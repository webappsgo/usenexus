package config

import (
	"fmt"
)

func SaveSchedulerTaskSettings(configPath, name string, settings SchedulerTaskConfig) error {
	if configPath == "" || name == "" {
		return fmt.Errorf("scheduler configuration path and task name are required")
	}
	_, document, err := readAreaDocumentForSave(configPath, "maintenance.yml")
	if err != nil {
		return err
	}
	scheduler := ensureYAMLMapValue(document.Content[0], "scheduler")
	task := ensureYAMLMapValue(scheduler, name)
	setYAMLScalar(task, "schedule", settings.Schedule, "!!str")
	setYAMLScalar(task, "enabled", fmt.Sprint(settings.Enabled), "!!bool")
	setYAMLScalar(task, "retry_on_fail", fmt.Sprint(settings.RetryOnFail), "!!bool")
	setYAMLScalar(task, "retry_delay", settings.RetryDelay, "!!str")
	setYAMLScalar(task, "timeout", NormalizeSchedulerTaskConfig(settings).Timeout, "!!str")
	return saveAreaDocument(configPath, "maintenance.yml", document)
}
