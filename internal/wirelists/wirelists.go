// Package wirelists bounds what a message's lists cost to decode. A limit on a message's
// bytes does not: an empty element of a list is two bytes on the wire and about ninety in
// memory, so 8 MiB of them (8 KB compressed) decode into hundreds of megabytes, and a check
// of the list's length runs only once all of it exists. A codec of this package counts first
// and decodes only a message whose lists are within its limit.
package wirelists

import (
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Proto is Connect's binary codec, refusing a message that holds more than limit list items
// and nested messages in all. Items of a list of numbers are not counted: a double is as
// large on the wire as in memory and an enum a quarter of that, and no plimsoll message
// lists another kind of number.
func Proto(limit int) connect.Codec {
	return codec{name: "proto", unmarshal: func(b []byte, m proto.Message) error {
		left := limit
		if err := countProto(b, m.ProtoReflect().Descriptor(), &left); err != nil {
			return err
		}
		if left < 0 {
			return tooMany(limit)
		}
		return proto.Unmarshal(b, m)
	}, append: proto.MarshalOptions{}.MarshalAppend}
}

// JSON is Connect's JSON codec under one of its names ("json", "json; charset=utf-8"),
// refusing a message in which one list or object holds more than limit items. The decoder
// refuses a list named twice in one message, so nothing adds up past the limit but the
// number lists of a list's items, which cost no more than an accepted module run's do.
func JSON(name string, limit int) connect.Codec {
	return codec{name: name, unmarshal: func(b []byte, m proto.Message) error {
		if err := CheckJSON(b, limit); err != nil {
			return err
		}
		// As Connect's own codec reads JSON: a field this side does not know is dropped.
		return protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(b, m)
	}, append: protojson.MarshalOptions{}.MarshalAppend}
}

// ErrTooMany is the refusal of a message whose lists hold more items than the limit.
var ErrTooMany = errors.New("the message's lists hold more than the limit")

func tooMany(limit int) error { return fmt.Errorf("%w, %d items", ErrTooMany, limit) }

// countProto takes each list item and each nested message of b, a message of type md, from
// left, and stops once left is negative. It descends into every message, and counts a field
// however often it is stated: a decoder merges a singular message stated twice, its lists
// added together, and makes one payload stated in place of another anew.
func countProto(b []byte, md protoreflect.MessageDescriptor, left *int) error {
	fields := md.Fields()
	for len(b) > 0 && *left >= 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		size := protowire.ConsumeFieldValue(num, typ, b)
		if size < 0 {
			return protowire.ParseError(size)
		}
		fd := fields.ByNumber(num)
		if fd != nil && typ == protowire.BytesType {
			switch fd.Kind() {
			case protoreflect.MessageKind:
				value, _ := protowire.ConsumeBytes(b)
				if err := countProto(value, fd.Message(), left); err != nil {
					return err
				}
				*left--
			case protoreflect.StringKind, protoreflect.BytesKind:
				if fd.IsList() {
					*left--
				}
			}
		}
		b = b[size:]
	}
	return nil
}

// jsonDepth is deeper than any plimsoll message nests.
const jsonDepth = 64

// CheckJSON refuses b when one of its lists or objects holds more than limit items. It reads
// only the structure; the decoder says what else is wrong with b, and stops where it is.
func CheckJSON(b []byte, limit int) error {
	var commas [jsonDepth]int // of each list or object open at this point
	depth := 0
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '"':
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		case '[', '{':
			if depth++; depth == jsonDepth {
				return errors.New("the message is nested too deep")
			}
			commas[depth] = 0
		case ']', '}':
			if depth--; depth < 0 {
				return errors.New("the message closes a list or an object it did not open")
			}
		case ',':
			if commas[depth]++; commas[depth] >= limit {
				return tooMany(limit)
			}
		}
	}
	return nil
}

type codec struct {
	name      string
	unmarshal func([]byte, proto.Message) error
	append    func([]byte, proto.Message) ([]byte, error)
}

func (c codec) Name() string { return c.name }

func (c codec) Marshal(message any) ([]byte, error) { return c.MarshalAppend(nil, message) }

func (c codec) MarshalAppend(dst []byte, message any) ([]byte, error) {
	m, ok := message.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("%T is not a proto.Message", message)
	}
	return c.append(dst, m)
}

func (c codec) Unmarshal(b []byte, message any) error {
	m, ok := message.(proto.Message)
	if !ok {
		return fmt.Errorf("%T is not a proto.Message", message)
	}
	if err := c.unmarshal(b, m); err != nil {
		return fmt.Errorf("unmarshal into %T: %w", message, err)
	}
	return nil
}
