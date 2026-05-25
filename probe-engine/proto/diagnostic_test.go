package proto

import (
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestExistingProtoFieldNumbersRemainStable(t *testing.T) {
	assertProtoFieldNumber(t, (&ScanConfig{}).ProtoReflect().Descriptor(), "chrome_path", 4)

	scanEvent := (&ScanEvent{}).ProtoReflect().Descriptor()
	assertProtoFieldNumber(t, scanEvent, "evidence", 4)
	assertProtoFieldNumber(t, scanEvent, "error", 5)
	assertProtoFieldNumber(t, scanEvent, "progress", 6)

	evidence := (&Evidence{}).ProtoReflect().Descriptor()
	assertProtoFieldNumber(t, evidence, "data_json", 4)
	assertProtoFieldNumber(t, evidence, "metadata", 5)
}

func assertProtoFieldNumber(
	t *testing.T,
	message protoreflect.MessageDescriptor,
	fieldName protoreflect.Name,
	want protoreflect.FieldNumber,
) {
	t.Helper()

	field := message.Fields().ByName(fieldName)
	if field == nil {
		t.Fatalf("%s.%s missing", message.FullName(), fieldName)
	}
	if got := field.Number(); got != want {
		t.Fatalf("%s.%s field number = %d, want %d", message.FullName(), fieldName, got, want)
	}
}
