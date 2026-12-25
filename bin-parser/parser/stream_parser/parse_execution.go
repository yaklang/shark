package stream_parser

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/yaklang/shark/bin-parser/parser/base"
	"github.com/yaklang/shark/internal/log"
	"github.com/yaklang/shark/internal/utils"
	"github.com/yaklang/shark/internal/codec"
)

// Explicit invocation state replaces the per-node Operator plus five captured
// functions. Each invocation still owns its reader, parser and rollback node;
// saved callbacks never depend on a mutable shared current-node slot.
type parseExecution struct {
	parser *DefParser
	reader *base.BitReader
	origin *base.Node
}

func (p *parseExecution) mode() string                         { return ParserMode }
func (p *parseExecution) parseStruct(*base.Node) (bool, error) { return false, nil }
func (p *parseExecution) parseNode(n *base.Node) error {
	// Another parser receives the raw node, just like exposed rule values.
	if s := p.parser.state; s != nil && s.lists != nil && n.Cfg.GetString("parser") != "default" {
		readLive(n)
	}
	return n.Parse(p.reader)
}

func (p *parseExecution) parseTerminal(node *base.Node) error {
	d, data := p.parser, p.reader
	//if node.Cfg.Has("parser") {
	//	secondValue, err := ExecParser(node)
	//	if err != nil {
	//		return fmt.Errorf("exec parser error: %w", err)
	//	}
	//	node.Cfg.SetItem("secondValue", secondValue)
	//	return nil
	//}
	if !NodeIsTerminal(node) {
		return fmt.Errorf("node %s is not terminal", node.Name)
	}
	if !NodeIsDelimiter(node) {
		itypeName := node.Cfg.GetItem(CfgType)
		if itypeName == nil {
			return errors.New("not set type")
		}
		typeName := utils.InterfaceToString(itypeName)
		if utils.StringArrayContains(baseType, typeName) {
			length, bounded, err := parseLengthByLengthConfig(node)
			if err != nil {
				return fmt.Errorf("get node length error: %w", err)
			}
			var buf []byte
			if bounded {
				buf, err = data.ReadBits(length)
			} else {
				buf, length, err = p.readUnbounded()
			}
			if err != nil {
				return fmt.Errorf("read bits error: %w", err)
			}
			if length == 0 {
				return nil
			}
			switch typeName {
			case "string":
				typeName = "bytes"
			case "bytes":
				typeName = "raw"
			case "utf16le", "utf16lez":
				typeName = "raw"
			}
			rawRes, err := d.write(buf, length)
			if err != nil {
				return fmt.Errorf("write error: %w", err)
			}
			node.Cfg.SetItem(CfgNodeResult, rawRes)
			if log.GetLevel() >= log.DebugLevel {
				log.Debugf("node %s result: %v", node.Name, codec.EncodeToHex(buf))
			}
			return nil
		} else {
			return errors.New("not support type")
		}
	} else {
		delimiter := utils.InterfaceToString(node.Cfg.GetItem(CfgDelimiter))
		if len(delimiter) == 0 {
			delimiter = utils.InterfaceToString(node.Cfg.GetItem(CfgDel))
			if len(delimiter) == 0 {
				return errors.New("delimiter length must be greater than 0")
			}
		}
		available, bounded, err := parseLengthByLengthConfig(node)
		if err != nil {
			return fmt.Errorf("delimiter boundary: %w", err)
		}
		// KMP preserves overlapping delimiter prefixes (e.g. aab in aaab).
		prefix := make([]int, len(delimiter))
		for i, matched := 1, 0; i < len(delimiter); i++ {
			for matched > 0 && delimiter[i] != delimiter[matched] {
				matched = prefix[matched-1]
			}
			if delimiter[i] == delimiter[matched] {
				matched++
			}
			prefix[i] = matched
		}
		delimitern := 0
		byts := []byte{}
		writeUnterminated := func() error {
			res, writeErr := d.write(byts, uint64(len(byts)*8))
			if writeErr != nil {
				return writeErr
			}
			node.Cfg.SetItem(CfgNodeResult, res)
			node.Cfg.SetItem(CfgConsumedBits, uint64(len(byts)*8))
			return nil
		}
		for {
			if bounded && (uint64(len(byts))+1)*8 > available {
				if node.Cfg.GetBool(CfgDelimiterOptional) && uint64(len(byts))*8 == available {
					return writeUnterminated()
				}
				return fmt.Errorf("delimiter not found within field boundary: %w", io.ErrUnexpectedEOF)
			}
			b, err := data.ReadByte()
			if err != nil {
				if (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && node.Cfg.GetBool(CfgDelimiterOptional) {
					return writeUnterminated()
				}
				return err
			}
			byts = append(byts, b)
			for delimitern > 0 && delimiter[delimitern] != b {
				delimitern = prefix[delimitern-1]
			}
			if delimiter[delimitern] == b {
				delimitern++
			}
			if delimitern == len(delimiter) {
				byts = byts[:len(byts)-delimitern]
				break
			}
		}
		res, err := d.write(byts, uint64(len(byts)*8))
		if err != nil {
			return err
		}
		node.Cfg.SetItem(CfgNodeResult, res)
		res, err = d.write([]byte(delimiter), uint64(len(delimiter)*8))
		if err != nil {
			return err
		}
		node.Cfg.SetItem(CfgConsumedBits, uint64((len(byts)+len(delimiter))*8))
		if log.GetLevel() >= log.DebugLevel {
			log.Debugf("node %s result: %v", node.Name, codec.EncodeToHex(byts))
		}
		return nil
	}
}

// readUnbounded gives a field that no length limits the rest of the input. Only
// the first such field may be empty: a rule repeating it would never finish.
func (p *parseExecution) readUnbounded() ([]byte, uint64, error) {
	data, bits, err := p.reader.ReadRemaining()
	if err != nil {
		return nil, 0, err
	}
	if s := p.parser.state; s != nil {
		if bits == 0 && s.drained {
			return nil, 0, io.EOF
		}
		s.drained = true
	}
	return data, bits, nil
}

func (p *parseExecution) backup() error {
	d, data := p.parser, p.reader
	d.bpPos = append(d.bpPos, d.ctx.GetUint64("pointer"))
	writer := d.ctx.GetItem("writer").(*base.BitWriter)
	d.bpOut = append(d.bpOut, writer.Snapshot())
	d.bpDrained = append(d.bpDrained, d.state != nil && d.state.drained)
	return data.Backup()
}

func (p *parseExecution) recovery() error {
	d, data, node := p.parser, p.reader, p.origin
	if len(d.bpPos) == 0 || len(d.bpOut) == 0 {
		return errors.New("no parser backup")
	}
	position := d.bpPos[len(d.bpPos)-1]
	writerState := d.bpOut[len(d.bpOut)-1]
	d.ctx.SetItem("pointer", position)
	buffer := node.Ctx.GetItem("buffer").(*bytes.Buffer)
	buffer.Truncate(int(position) / 8)
	writer := d.ctx.GetItem("writer").(*base.BitWriter)
	if err := writer.Restore(writerState); err != nil {
		return fmt.Errorf("restore output writer: %w", err)
	}
	if d.state != nil {
		d.state.drained = d.bpDrained[len(d.bpDrained)-1]
	}
	d.bpPos = d.bpPos[:len(d.bpPos)-1]
	d.bpOut = d.bpOut[:len(d.bpOut)-1]
	d.bpDrained = d.bpDrained[:len(d.bpDrained)-1]
	return data.Recovery()
}

func (p *parseExecution) popBackup() error {
	d, data := p.parser, p.reader
	if len(d.bpPos) == 0 || len(d.bpOut) == 0 {
		return errors.New("no parser backup")
	}
	d.bpPos = d.bpPos[:len(d.bpPos)-1]
	d.bpOut = d.bpOut[:len(d.bpOut)-1]
	d.bpDrained = d.bpDrained[:len(d.bpDrained)-1]
	return data.PopBackup()
}
