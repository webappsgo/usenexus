package logdelivery

import (
	"context"
	"log/slog"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"time"
)

type Handler struct {
	next         slog.Handler
	delivery     *Delivery
	attrs        []groupedAttr
	groups       []string
	secrets      []string
	includeDebug bool
}

type groupedAttr struct {
	groups []string
	attr   slog.Attr
}

// NewHandler sends a copy of each enabled record to the remote queues after
// the local handler has processed the original record.
func NewHandler(next slog.Handler, delivery *Delivery, secrets []string, includeDebug bool) *Handler {
	clean := make([]string, 0, len(secrets))
	for _, secret := range secrets {
		if secret != "" {
			clean = append(clean, secret)
		}
	}
	sort.Slice(clean, func(i, j int) bool { return len(clean[i]) > len(clean[j]) })
	return &Handler{next: next, delivery: delivery, secrets: clean, includeDebug: includeDebug}
}

func (handler *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return handler.next.Enabled(ctx, level)
}

func (handler *Handler) Handle(ctx context.Context, record slog.Record) error {
	if err := handler.next.Handle(ctx, record); err != nil {
		return err
	}
	if record.Level <= slog.LevelDebug && !handler.includeDebug {
		return nil
	}
	fields := make(map[string]any, record.NumAttrs()+len(handler.attrs))
	for _, attr := range handler.attrs {
		addAttr(fields, attr.groups, attr.attr, handler.secrets)
	}
	record.Attrs(func(attr slog.Attr) bool {
		addAttr(fields, handler.groups, attr, handler.secrets)
		return true
	})
	if _, exists := fields["category"]; !exists {
		category := "server"
		if record.Level >= slog.LevelError {
			category = "error"
		} else if record.Level <= slog.LevelDebug {
			category = "debug"
		}
		fields["category"] = category
	}
	message := redact(record.Message, handler.secrets)
	timestamp := record.Time
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	handler.delivery.Send(event{Time: timestamp, Level: record.Level.String(), Message: message, Fields: fields})
	return nil
}

func (handler *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *handler
	clone.next = handler.next.WithAttrs(attrs)
	clone.attrs = append([]groupedAttr(nil), handler.attrs...)
	for _, attr := range attrs {
		clone.attrs = append(clone.attrs, groupedAttr{groups: append([]string(nil), handler.groups...), attr: attr})
	}
	return &clone
}

func (handler *Handler) WithGroup(name string) slog.Handler {
	clone := *handler
	clone.next = handler.next.WithGroup(name)
	if name != "" {
		clone.groups = append(append([]string(nil), handler.groups...), name)
	}
	return &clone
}

func addAttr(fields map[string]any, groups []string, attr slog.Attr, secrets []string) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}
	if attr.Value.Kind() == slog.KindGroup {
		prefix := append(append([]string(nil), groups...), attr.Key)
		for _, child := range attr.Value.Group() {
			addAttr(fields, prefix, child, secrets)
		}
		return
	}
	key := strings.Join(append(append([]string(nil), groups...), attr.Key), ".")
	if key == "" {
		return
	}
	fields[key] = redactAny(attr.Value.Any(), attr.Key, secrets)
}

func redactAny(value any, key string, secrets []string) any {
	return redactValue(reflect.ValueOf(value), key, secrets)
}

func redactValue(value reflect.Value, field string, secrets []string) any {
	if !value.IsValid() {
		return nil
	}
	for value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return nil
		}
		value = value.Elem()
	}
	if isSensitiveField(field) {
		return "[REDACTED]"
	}
	if value.CanInterface() {
		if timestamp, ok := value.Interface().(time.Time); ok {
			return timestamp.UTC()
		}
		if failure, ok := value.Interface().(error); ok {
			return redact(failure.Error(), secrets)
		}
	}
	switch value.Kind() {
	case reflect.String:
		return redact(value.String(), secrets)
	case reflect.Map:
		result := make(map[string]any, value.Len())
		iterator := value.MapRange()
		for iterator.Next() {
			if iterator.Key().Kind() == reflect.String {
				key := iterator.Key().String()
				result[redact(key, secrets)] = redactValue(iterator.Value(), key, secrets)
			}
		}
		return result
	case reflect.Slice, reflect.Array:
		if value.Type().Elem().Kind() == reflect.Uint8 {
			data := make([]byte, value.Len())
			for index := range data {
				data[index] = byte(value.Index(index).Uint())
			}
			return redact(string(data), secrets)
		}
		result := make([]any, value.Len())
		for index := range result {
			result[index] = redactValue(value.Index(index), field, secrets)
		}
		return result
	case reflect.Struct:
		result := make(map[string]any, value.NumField())
		for index := 0; index < value.NumField(); index++ {
			definition := value.Type().Field(index)
			if definition.PkgPath != "" {
				continue
			}
			name := strings.Split(definition.Tag.Get("json"), ",")[0]
			if name == "-" {
				continue
			}
			if name == "" {
				name = definition.Name
			}
			result[name] = redactValue(value.Field(index), name, secrets)
		}
		return result
	case reflect.Bool:
		return value.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return value.Uint()
	case reflect.Float32, reflect.Float64:
		return value.Float()
	default:
		if value.CanInterface() {
			return value.Interface()
		}
		return nil
	}
}

func redact(value string, secrets []string) string {
	for _, secret := range secrets {
		value = strings.ReplaceAll(value, secret, "[REDACTED]")
	}
	return value
}

// RedactText masks configured credentials before text enters a local log sink.
func RedactText(value string, secrets []string) string {
	return redact(value, secrets)
}

// RedactValue masks sensitive fields and configured credentials recursively.
func RedactValue(value any, field string, secrets []string) any {
	return redactAny(value, field, secrets)
}

// SecretValues collects configured credential strings so they can be removed
// from messages and attributes before an event enters a remote queue.
func SecretValues(value any) []string {
	secrets := make([]string, 0)
	collectSecrets(reflect.ValueOf(value), "", &secrets)
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return secrets
}

func collectSecrets(value reflect.Value, field string, secrets *[]string) {
	if !value.IsValid() {
		return
	}
	for value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return
		}
		value = value.Elem()
	}
	sensitive := isSensitiveField(field)
	switch value.Kind() {
	case reflect.Struct:
		for index := 0; index < value.NumField(); index++ {
			collectSecrets(value.Field(index), value.Type().Field(index).Name, secrets)
		}
	case reflect.Map:
		iterator := value.MapRange()
		for iterator.Next() {
			key := iterator.Key()
			if key.Kind() == reflect.String {
				childName := key.String()
				if sensitive {
					childName = field
				}
				collectSecrets(iterator.Value(), childName, secrets)
			}
		}
	case reflect.Slice, reflect.Array:
		for index := 0; index < value.Len(); index++ {
			collectSecrets(value.Index(index), field, secrets)
		}
	case reflect.String:
		text := value.String()
		if sensitive && text != "" {
			*secrets = append(*secrets, text)
			return
		}
		if parsed, err := url.Parse(text); err == nil && parsed.User != nil {
			if username := parsed.User.Username(); username != "" {
				*secrets = append(*secrets, username)
			}
			if password, ok := parsed.User.Password(); ok && password != "" {
				*secrets = append(*secrets, password)
			}
		}
		if parsed, err := url.Parse(text); err == nil {
			for key, values := range parsed.Query() {
				if isSensitiveField(key) {
					*secrets = append(*secrets, values...)
				}
			}
		}
	}
}

func isSensitiveField(name string) bool {
	name = strings.ToLower(strings.ReplaceAll(name, "_", ""))
	for _, marker := range []string{"password", "token", "secret", "credential", "username", "privatekey", "clientkey", "encryptionkey"} {
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}
