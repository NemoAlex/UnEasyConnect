package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"strings"

	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/diagnostic"
	"uneasyconnect/internal/protocol"
)

type graphCheckCodePayload struct {
	Coordinates [][]int `json:"coordinates"`
	Width       int     `json:"width"`
	Height      int     `json:"height"`
}

func graphCheckCodeFromResponse(response authchallenge.ClickCaptchaResponse, imgData []byte) (string, error) {
	coordinates := make([][]int, 0, len(response.Points))
	for _, point := range response.Points {
		coordinates = append(coordinates, []int{point.X, point.Y})
	}
	width, height := response.Width, response.Height
	if width <= 0 || height <= 0 {
		var err error
		width, height, err = decodeImageSize(imgData)
		if err != nil {
			return "", fmt.Errorf("failed to decode captcha image size: %w", err)
		}
	}
	return marshalGraphCheckCode(graphCheckCodePayload{
		Coordinates: coordinates,
		Width:       width,
		Height:      height,
	})
}

func isValidCoordinates(coordinates [][]int) bool {
	if len(coordinates) == 0 {
		return false
	}
	for _, pair := range coordinates {
		if len(pair) != 2 {
			return false
		}
	}
	return true
}

func decodeImageSize(imgData []byte) (int, int, error) {
	if len(imgData) == 0 {
		return 0, 0, fmt.Errorf("empty image data")
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(imgData))
	if err != nil {
		return 0, 0, err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return 0, 0, fmt.Errorf("invalid image dimensions: %dx%d", cfg.Width, cfg.Height)
	}
	return cfg.Width, cfg.Height, nil
}

func marshalGraphCheckCode(payload graphCheckCodePayload) (string, error) {
	if !isValidCoordinates(payload.Coordinates) {
		return "", fmt.Errorf("invalid coordinates")
	}
	if payload.Width <= 0 || payload.Height <= 0 {
		return "", fmt.Errorf("invalid dimensions: %dx%d", payload.Width, payload.Height)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// The desktop protocol's enable flag doesn't distinguish the two formats.
// A narrow banner is a hint only. Never probe the gateway with trial answers.
func captchaMode(preference string, width, height int) string {
	if preference == "click" || preference == "text" {
		return preference
	}
	if width*2 >= height*5 {
		return "text"
	}
	return "click"
}

func (s *Session) promptGraphCode(data []byte, path string) (string, error) {
	w, h, err := decodeImageSize(data)
	if err != nil || w > 2048 || h > 2048 {
		return "", errors.New("aTrust 验证码图片无效或尺寸过大")
	}
	mode := captchaMode(s.captchaType, w, h)
	for {
		if err := s.ctx.Err(); err != nil {
			return "", err
		}
		diagnostic.Printf(s.ctx, "atrust.captcha mode=%s width=%d height=%d", mode, w, h)
		if mode == "text" {
			ch := authchallenge.TextCaptchaChallenge{Image: data, OutputPath: path, Message: "请输入图中字符"}
			response, err := s.challengeHandler.HandleTextCaptcha(ch)
			if !errors.Is(err, protocol.ErrSwitchCaptcha) {
				if err != nil {
					return "", err
				}
				if err := ch.Validate(response); err != nil {
					return "", err
				}
				return strings.TrimSpace(response.Code), nil
			}
			mode = "click"
		} else {
			response, err := s.challengeHandler.HandleClickCaptcha(authchallenge.ClickCaptchaChallenge{Image: data, OutputPath: path, Message: "请按图片提示依次点选"})
			if !errors.Is(err, protocol.ErrSwitchCaptcha) {
				if err != nil {
					return "", err
				}
				return graphCheckCodeFromResponse(response, data)
			}
			mode = "text"
		}
		// A manual choice also applies to refreshes and retries in this login.
		s.captchaType = mode
	}
}
