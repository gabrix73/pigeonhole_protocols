// SPDX-License-Identifier: AGPL-3.0-only

package zine

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// CompressToZine optionally transcodes an arbitrary image or audio file into a
// metadata-stripped, size-budgeted WebP/AVIF or low-bitrate Ogg Opus file using
// local CLI tools (cwebp / ffmpeg) when present in PATH. The core protocol
// remains 100% pure-Go and never requires these external tools.
func CompressToZine(ctx context.Context, inputPath string, preferAVIF bool) (data []byte, mime string, name string, err error) {
	ext := strings.ToLower(filepath.Ext(inputPath))
	base := strings.TrimSuffix(filepath.Base(inputPath), ext)
	tmpDir, err := os.MkdirTemp("", "pigeonhole-zine-compress-*")
	if err != nil {
		return nil, "", "", err
	}
	defer os.RemoveAll(tmpDir)

	switch ext {
	case ".jpg", ".jpeg", ".png", ".bmp", ".gif", ".webp", ".avif", ".tif", ".tiff":
		if preferAVIF {
			if ff, lookErr := exec.LookPath("ffmpeg"); lookErr == nil {
				outPath := filepath.Join(tmpDir, base+".avif")
				cmd := exec.CommandContext(ctx, ff,
					"-y", "-i", inputPath,
					"-map_metadata", "-1",
					"-vf", "scale='min(640,iw)':-2",
					"-c:v", "libaom-av1", "-still-picture", "1", "-crf", "40", "-b:v", "0",
					outPath,
				)
				if out, runErr := cmd.CombinedOutput(); runErr != nil {
					return nil, "", "", fmt.Errorf("ffmpeg avif encode failed: %w: %s", runErr, strings.TrimSpace(string(out)))
				}
				raw, err := os.ReadFile(outPath)
				if err != nil {
					return nil, "", "", err
				}
				clean, err := SanitizeMedia(MIMEAVIF, raw)
				return clean, MIMEAVIF, SanitizeFilename(base + ".avif"), err
			}
		}
		if cwebp, lookErr := exec.LookPath("cwebp"); lookErr == nil {
			outPath := filepath.Join(tmpDir, base+".webp")
			cmd := exec.CommandContext(ctx, cwebp, "-quiet", "-q", "45", "-metadata", "none", "-resize", "640", "0", inputPath, "-o", outPath)
			if out, runErr := cmd.CombinedOutput(); runErr != nil {
				return nil, "", "", fmt.Errorf("cwebp failed: %w: %s", runErr, strings.TrimSpace(string(out)))
			}
			raw, err := os.ReadFile(outPath)
			if err != nil {
				return nil, "", "", err
			}
			clean, err := SanitizeMedia(MIMEWebP, raw)
			return clean, MIMEWebP, SanitizeFilename(base + ".webp"), err
		}
		if ff, lookErr := exec.LookPath("ffmpeg"); lookErr == nil {
			outPath := filepath.Join(tmpDir, base+".webp")
			cmd := exec.CommandContext(ctx, ff,
				"-y", "-i", inputPath,
				"-map_metadata", "-1",
				"-vf", "scale='min(640,iw)':-2",
				"-c:v", "libwebp", "-quality", "45",
				outPath,
			)
			if out, runErr := cmd.CombinedOutput(); runErr != nil {
				return nil, "", "", fmt.Errorf("ffmpeg webp encode failed: %w: %s", runErr, strings.TrimSpace(string(out)))
			}
			raw, err := os.ReadFile(outPath)
			if err != nil {
				return nil, "", "", err
			}
			clean, err := SanitizeMedia(MIMEWebP, raw)
			return clean, MIMEWebP, SanitizeFilename(base + ".webp"), err
		}
		return nil, "", "", fmt.Errorf("neither cwebp nor ffmpeg found in PATH for image compression")

	case ".wav", ".mp3", ".flac", ".m4a", ".ogg", ".opus":
		ff, lookErr := exec.LookPath("ffmpeg")
		if lookErr != nil {
			return nil, "", "", fmt.Errorf("ffmpeg not found in PATH for Opus audio compression")
		}
		outPath := filepath.Join(tmpDir, base+".ogg")
		cmd := exec.CommandContext(ctx, ff,
			"-y", "-i", inputPath,
			"-vn", "-map_metadata", "-1",
			"-ac", "1", "-c:a", "libopus", "-b:a", "12k", "-application", "voip",
			outPath,
		)
		if out, runErr := cmd.CombinedOutput(); runErr != nil {
			return nil, "", "", fmt.Errorf("ffmpeg opus encode failed: %w: %s", runErr, strings.TrimSpace(string(out)))
		}
		raw, err := os.ReadFile(outPath)
		if err != nil {
			return nil, "", "", err
		}
		clean, err := SanitizeMedia(MIMEOggOpus, raw)
		return clean, MIMEOggOpus, SanitizeFilename(base + ".ogg"), err

	default:
		// Pass through tracker/already-valid formats directly via SanitizeMedia.
		raw, err := os.ReadFile(inputPath)
		if err != nil {
			return nil, "", "", err
		}
		m, err := DetectMIME(inputPath, raw)
		if err != nil {
			return nil, "", "", err
		}
		clean, err := SanitizeMedia(m, raw)
		return clean, m, SanitizeFilename(filepath.Base(inputPath)), err
	}
}
