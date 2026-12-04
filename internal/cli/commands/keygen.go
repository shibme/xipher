package commands

import (
	"fmt"
	"os"
	"strings"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"xipher.org/xipher"
	"xipher.org/xipher/internal/utils"
)

func keygenCommand() *cobra.Command {
	if keygenCmd == nil {
		keygenCmd = &cobra.Command{
			Use:   "keygen",
			Short: "Generate a key pair, or derive a public key from a password/secret key",
			Run: func(cmd *cobra.Command, args []string) {
				jsonFormat, _ := cmd.Flags().GetBool(jsonFlag.name)
				resultMap := make(map[string]interface{})
				publicKeyFilePath := cmd.Flag(publicKeyFileFlag.name).Value.String()
				ignoreFlag, _ := cmd.Flags().GetBool(ignorePasswordCheckFlag.name)
				autoGen, _ := cmd.Flags().GetBool(autoGenerateSecretKey.name)
				quantumSafe, _ := cmd.Flags().GetBool(quantumSafeFlag.name)
				useEcc, _ := cmd.Flags().GetBool(eccFlag.name)
				// Post-quantum is on by default; --ecc opts out. --quantum-safe=false
				// also disables it, so scripts that already pass it keep working.
				quantumSafe = quantumSafe && !useEcc
				var secret string
				var err error
				if autoGen {
					var sk *xipher.SecretKey
					if sk, err = xipher.NewSecretKey(); err != nil {
						exitOnError(err, jsonFormat)
					}
					if secret, err = sk.String(); err != nil {
						exitOnError(err, jsonFormat)
					}
					if jsonFormat {
						resultMap["secretKey"] = secret
					} else {
						fmt.Println("Secret Key:", color.HiBlackString(secret))
						fmt.Println(color.YellowString("Keep this secret key private. Anyone with it can decrypt your data."))
					}
				} else {
					password, err := getPasswordOrSecretKeyFromUser(true, ignoreFlag)
					if err != nil {
						exitOnError(err, jsonFormat)
					}
					secret = string(password)
				}
				pubKeyStr, pubKeyUrl, err := utils.GetPublicKey(secret, quantumSafe)
				if err != nil {
					exitOnError(err, jsonFormat)
				}
				resultMap["postQuantum"] = quantumSafe
				if publicKeyFilePath != "" {
					if !strings.HasSuffix(publicKeyFilePath, xipherPubKeyFileExt) {
						publicKeyFilePath += xipherPubKeyFileExt
					}
					if err := os.WriteFile(publicKeyFilePath, []byte(pubKeyStr), 0600); err != nil {
						exitOnError(err, jsonFormat)
					}
					if jsonFormat {
						resultMap["publicKeyFile"] = publicKeyFilePath
					} else {
						fmt.Println("Public Key saved to:", color.GreenString(publicKeyFilePath))
					}
				} else {
					if jsonFormat {
						resultMap["publicKey"] = pubKeyStr
					} else {
						fmt.Println("Public Key:", color.GreenString(pubKeyStr))
					}
				}
				if pubKeyUrl != "" {
					if jsonFormat {
						resultMap["publicKeyUrl"] = pubKeyUrl
					} else {
						fmt.Println("Public Key URL:", color.HiCyanString(pubKeyUrl))
					}
				}
				if jsonFormat {
					fmt.Println(toJsonString(resultMap))
				} else {
					if quantumSafe {
						fmt.Println("Post-quantum:", color.GreenString("on (X25519 + ML-KEM-1024)"))
					} else {
						fmt.Println("Post-quantum:", color.YellowString("off (ECC)"))
					}
					fmt.Println("This public key is safe to share with anyone.")
				}
			},
		}
		keygenCmd.Flags().BoolP(ignorePasswordCheckFlag.fields())
		keygenCmd.Flags().StringP(publicKeyFileFlag.fields())
		keygenCmd.Flags().BoolP(autoGenerateSecretKey.fields())
		keygenCmd.Flags().BoolP(quantumSafeFlag.fields())
		keygenCmd.Flags().BoolP(eccFlag.fields())
	}
	return keygenCmd
}
