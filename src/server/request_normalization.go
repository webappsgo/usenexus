package server

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
)

var errInvalidSecretInput = service.ErrPasswordSurroundingWhitespace

type requestJSONDecoder struct {
	*json.Decoder
}

func newRequestJSONDecoder(reader io.Reader) *requestJSONDecoder {
	return &requestJSONDecoder{Decoder: json.NewDecoder(reader)}
}

func (decoder *requestJSONDecoder) Decode(target any) error {
	if err := decoder.Decoder.Decode(target); err != nil {
		return err
	}
	return normalizeRequestModel(target)
}

func normalizeRequestModel(model any) error {
	value := reflect.ValueOf(model)
	if value.Kind() != reflect.Pointer || value.IsNil() {
		return errors.New("request model must be a non-nil pointer")
	}
	return normalizeRequestValue(value.Elem(), "")
}

func normalizeRequestValue(value reflect.Value, secretTag string) error {
	if !value.IsValid() {
		return nil
	}
	if value.Kind() == reflect.Interface {
		if value.IsNil() {
			return nil
		}
		inner := reflect.New(value.Elem().Type()).Elem()
		inner.Set(value.Elem())
		if err := normalizeRequestValue(inner, secretTag); err != nil {
			return err
		}
		value.Set(inner)
		return nil
	}
	if value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return nil
		}
		return normalizeRequestValue(value.Elem(), secretTag)
	}
	switch value.Kind() {
	case reflect.String:
		if secretTag == "true" {
			if strings.TrimSpace(value.String()) != value.String() {
				return errInvalidSecretInput
			}
			return nil
		}
		value.SetString(strings.TrimSpace(value.String()))
	case reflect.Struct:
		if value.Type() == reflect.TypeOf(time.Time{}) {
			return nil
		}
		for index := 0; index < value.NumField(); index++ {
			field := value.Field(index)
			if !field.CanSet() {
				continue
			}
			if err := normalizeRequestValue(field, value.Type().Field(index).Tag.Get("secret")); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		for index := 0; index < value.Len(); index++ {
			if err := normalizeRequestValue(value.Index(index), secretTag); err != nil {
				return err
			}
		}
	case reflect.Map:
		if value.IsNil() {
			return nil
		}
		iterator := value.MapRange()
		for iterator.Next() {
			item := reflect.New(value.Type().Elem()).Elem()
			item.Set(iterator.Value())
			if err := normalizeRequestValue(item, secretTag); err != nil {
				return err
			}
			value.SetMapIndex(iterator.Key(), item)
		}
	}
	return nil
}
