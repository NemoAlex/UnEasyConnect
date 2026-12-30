module uneasyconnect

go 1.25.0

require (
	github.com/Microsoft/go-winio v0.6.2
	gitee.com/Trisia/gotlcp v1.3.24
	github.com/boombuler/barcode v1.0.1-0.20190219062509-6c824513bacc
	github.com/ebitengine/purego v0.11.3
	github.com/emmansun/gmsm v0.29.2
	github.com/pquerna/otp v1.5.0
	github.com/refraction-networking/utls v1.8.2
	golang.org/x/crypto v0.37.0
	golang.org/x/net v0.39.0
	golang.org/x/sys v0.38.0
	golang.org/x/term v0.31.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
	golang.zx2c4.com/wireguard v0.0.0-20260522210424-ecfc5a8d5446
	gopkg.in/yaml.v3 v3.0.1
	gvisor.dev/gvisor v0.0.0-20250503011706-39ed1f5ac29c
	inet.af/netaddr v0.0.0-20230525184311-b8eac61e914a
	software.sslmate.com/src/go-pkcs12 v0.7.4
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/klauspost/compress v1.17.4 // indirect
	go4.org/intern v0.0.0-20211027215823-ae77deb06f29 // indirect
	go4.org/unsafe/assume-no-moving-gc v0.0.0-20230525183740-e7c30c78aeb2 // indirect
	golang.org/x/time v0.7.0 // indirect
)

replace inet.af/netaddr => github.com/inetaf/netaddr v0.0.0-20230525184311-b8eac61e914a
