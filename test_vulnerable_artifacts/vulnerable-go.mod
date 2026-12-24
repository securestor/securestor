module github.com/securestor/test/vulnerable-go-app

go 1.19

require (
	// CVE-2022-27664 - HTTP/2 DoS - CVSS 7.5
	golang.org/x/net v0.0.0-20220722155237-a158d28d115b
	
	// CVE-2022-32149 - Denial of Service - CVSS 7.5
	golang.org/x/text v0.3.7
	
	// CVE-2022-27191 - SSH Crash - CVSS 7.5
	golang.org/x/crypto v0.0.0-20220314234659-1baeb1ce4c0b
	
	// CVE-2021-38561 - Path Traversal - CVSS 7.5
	golang.org/x/text v0.3.6
	
	// CVE-2022-41717 - HTTP/2 DoS - CVSS 5.3
	golang.org/x/net v0.0.0-20221014081412-f15817d10f9b
	
	// Vulnerable third-party dependencies
	
	// CVE-2021-41098 - CSRF in Gin - CVSS 8.1
	github.com/gin-gonic/gin v1.7.4
	
	// CVE-2020-26160 - JWT Authentication Bypass - CVSS 7.5
	github.com/dgrijalva/jwt-go v3.2.0+incompatible
	
	// CVE-2022-29526 - Path Traversal - CVSS 8.8
	golang.org/x/sys v0.0.0-20220412211240-33da011f77ad
	
	// CVE-2020-15114 - etcd Authentication Bypass - CVSS 9.8
	go.etcd.io/etcd v0.5.0-alpha.5.0.20200425165423-262c93980547
	
	// CVE-2022-21698 - Prometheus client_golang DoS - CVSS 7.5
	github.com/prometheus/client_golang v1.11.0
	
	// CVE-2021-3121 - GoGo Protobuf Panic - CVSS 8.6
	github.com/gogo/protobuf v1.3.1
	
	// CVE-2020-8911 - AWS SDK Information Disclosure - CVSS 5.6
	github.com/aws/aws-sdk-go v1.34.0
	
	// CVE-2022-24675 - Go stdlib encoding/pem - CVSS 7.5
	// Affects Go < 1.17.9
	
	// Vulnerable gRPC
	google.golang.org/grpc v1.40.0
)
