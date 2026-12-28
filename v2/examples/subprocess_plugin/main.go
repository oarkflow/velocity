// Command subprocess_plugin is an example external Velocity plugin
// program speaking the subprocess framed-JSON-RPC protocol (see
// docs/OPERATIONS.md): 4-byte big-endian length + JSON frame on
// stdin/stdout. Stdlib only, so any language can implement it.
//
// Operations: echo {msg} -> {msg}, add {a,b} -> {sum}, fail -> error,
// sleep {ms} -> {slept_ms} (for timeout testing).
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

type frame struct {
	Type         string         `json:"type"`
	ID           string         `json:"id,omitempty"`
	Protocol     int            `json:"protocol,omitempty"`
	Name         string         `json:"name,omitempty"`
	Version      string         `json:"version,omitempty"`
	Operation    string         `json:"operation,omitempty"`
	Operations   []string       `json:"operations,omitempty"`
	Capabilities []string       `json:"capabilities,omitempty"`
	Config       map[string]any `json:"config,omitempty"`
	Input        map[string]any `json:"input,omitempty"`
	Output       map[string]any `json:"output,omitempty"`
	Error        string         `json:"error,omitempty"`
}

func readFrame(r io.Reader) (frame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return frame{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > 16<<20 {
		return frame{}, fmt.Errorf("frame too large: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return frame{}, err
	}
	var f frame
	return f, json.Unmarshal(buf, &f)
}

func writeFrame(w io.Writer, f frame) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func num(v any) float64 { f, _ := v.(float64); return f }

func main() {
	for {
		f, err := readFrame(os.Stdin)
		if err != nil {
			return // host closed stdin or killed us
		}
		switch f.Type {
		case "hello":
			if f.Protocol != 1 {
				_ = writeFrame(os.Stdout, frame{Type: "error",
					Error: fmt.Sprintf("unsupported protocol %d", f.Protocol)})
				return
			}
			_ = writeFrame(os.Stdout, frame{Type: "hello_ack", Protocol: 1,
				Name: "example-echo", Version: "1.0.0",
				Operations:   []string{"echo", "add", "fail", "sleep"},
				Capabilities: []string{}})
		case "call":
			resp := frame{Type: "result", ID: f.ID}
			switch f.Operation {
			case "echo":
				resp.Output = map[string]any{"msg": f.Input["msg"]}
			case "add":
				resp.Output = map[string]any{"sum": num(f.Input["a"]) + num(f.Input["b"])}
			case "sleep":
				ms := num(f.Input["ms"])
				time.Sleep(time.Duration(ms) * time.Millisecond)
				resp.Output = map[string]any{"slept_ms": ms}
			case "fail":
				resp.Error = "example plugin: deliberate failure"
			default:
				resp.Error = "unknown operation " + f.Operation
			}
			_ = writeFrame(os.Stdout, resp)
		case "shutdown":
			return
		default:
			_ = writeFrame(os.Stdout, frame{Type: "error", ID: f.ID,
				Error: "unknown frame type " + f.Type})
		}
	}
}
