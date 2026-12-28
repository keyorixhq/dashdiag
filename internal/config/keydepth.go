package config

import (
	"fmt"
	"strings"

	"github.com/spf13/viper"
)

// maxKeyDepth is the deepest settings path a config file may contain. The
// deepest real one is 3 (services, list item, field), so 64 leaves ample room.
// Reading settings back out of viper costs far more than linearly in path
// depth, so a file of a few KB with one very deep path could take seconds and
// hundreds of MiB; such a file is refused right after decoding, before viper
// walks it.
const maxKeyDepth = 64

// newViper returns a viper instance whose decoders refuse a config nested
// deeper than maxKeyDepth, in every format viper reads (Load picks it from the
// file extension: YAML, JSON, TOML or env).
func newViper() *viper.Viper {
	return viper.NewWithOptions(viper.WithDecoderRegistry(depthLimitedDecoders{viper.NewCodecRegistry()}))
}

type depthLimitedDecoders struct{ viper.DecoderRegistry }

func (r depthLimitedDecoders) Decoder(format string) (viper.Decoder, error) {
	d, err := r.DecoderRegistry.Decoder(format)
	if err != nil {
		return nil, err
	}
	return depthLimitedDecoder{d}, nil
}

type depthLimitedDecoder struct{ viper.Decoder }

func (d depthLimitedDecoder) Decode(b []byte, v map[string]any) error {
	if err := d.Decoder.Decode(b, v); err != nil {
		return err
	}
	if deeperThan(v, maxKeyDepth) {
		return fmt.Errorf("settings nested deeper than %d levels (a dot in a key counts as a level)", maxKeyDepth)
	}
	return nil
}

// deeperThan reports whether any path in v has more than limit levels. A map
// key counts one level plus one for each dot in it, because viper splits keys
// on dots; a list counts one level. It never recurses past limit.
func deeperThan(v any, limit int) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if childTooDeep(k, child, limit) {
				return true
			}
		}
	case map[any]any:
		for k, child := range x {
			if childTooDeep(fmt.Sprint(k), child, limit) {
				return true
			}
		}
	case []any:
		if limit < 1 {
			return true
		}
		for _, child := range x {
			if deeperThan(child, limit-1) {
				return true
			}
		}
	}
	return false
}

func childTooDeep(key string, child any, limit int) bool {
	rest := limit - 1 - strings.Count(key, ".")
	return rest < 0 || deeperThan(child, rest)
}
