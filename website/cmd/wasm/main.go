//go:build js && wasm

package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"syscall/js"

	"github.com/MicahParks/jwkset/website/tool"
)

type response struct {
	Status int `json:"status"`
	Data   any `json:"data"`
}

type message struct {
	Message string `json:"message"`
}

func handle[Req, Resp any](f func(Req) (Resp, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		resp := respond(args, f)
		b, err := json.Marshal(resp)
		if err != nil {
			b, _ = json.Marshal(response{Status: http.StatusInternalServerError, Data: message{Message: err.Error()}})
		}
		return string(b)
	})
}

func respond[Req, Resp any](args []js.Value, f func(Req) (Resp, error)) response {
	if len(args) != 1 || args[0].Type() != js.TypeString {
		return response{Status: http.StatusBadRequest, Data: message{Message: "Expected one JSON string."}}
	}
	var req Req
	err := json.Unmarshal([]byte(args[0].String()), &req)
	if err != nil {
		return response{Status: http.StatusBadRequest, Data: message{Message: "Failed to parse the request: " + err.Error()}}
	}
	out, err := f(req)
	switch {
	case errors.Is(err, tool.ErrRequest):
		return response{Status: http.StatusUnprocessableEntity, Data: message{Message: sentence(strings.TrimPrefix(err.Error(), tool.ErrRequest.Error()+": "))}}
	case err != nil:
		return response{Status: http.StatusInternalServerError, Data: message{Message: sentence(err.Error())}}
	}
	return response{Status: http.StatusOK, Data: out}
}

func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

func main() {
	js.Global().Set("jwkset", js.ValueOf(map[string]any{
		"generate": handle(tool.Generate),
		"inspect":  handle(tool.Inspect),
		"pem":      handle(tool.PEM),
	}))
	select {}
}
