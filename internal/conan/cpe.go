package conan

import (
	"regexp"
	"strings"
)

// Vulnerability databases name C and C++ libraries by vendor and product. Scanners try the
// Conan name for both, which finds openssl:openssl but not haxx:curl. These are the other names,
// for libraries of ConanCenter: <conan name> <vendor>[:<product>] …, the product being the Conan
// name if there is none. Client libraries that share a name with a server (libpq,
// libmysqlclient) are left out: nearly all of those findings would be about the server.
const cpeNames = `
apr-util apache
arrow apache
asn1c asn1c_project
bacnet-stack bacnetstack:bacnet_stack
bdwgc bdwgc_project
binutils gnu
boringssl google
botan botan_project
brotli google
bzip2 bzip
bzip3 bzip3_project
c-ares c-ares_project
c-blosc2 blosc c-blosc2_project
cairo cairographics
capstone capstone-engine
cereal usc
cfitsio nasa
civetweb civetweb_project
cjson davegamble cjson_project
cpp-httplib yhirose cpp-httplib_project
cpython python:python python_software_foundation
crowcpp-crow crowcpp:crow
cryptopp cryptopp:crypto++
cyclonedds eclipse
cyrus-sasl cyrusimap carnegie_mellon_university cmu
dav1d videolan
dbus freedesktop
dcmtk offis
djvulibre djvulibre_project
dr_libs mackron
duktape duktape_project
elfutils elfutils_project
expat libexpat_project:libexpat
fast-dds eprosima:fast_dds
flac flac_project
flatbuffers google
flatcc flatcc_project
flex westes
fltk fltk_project
folly facebook
fontconfig fontconfig_project
freeimage freeimage_project
freexl freexl_project gaia-gis
fribidi gnu
gdal osgeo
gdk-pixbuf gnome
gettext gnu
giflib giflib_project
glib gnome
gmp gmplib
gnutls gnu
gperftools gperftools_project csilvers
gsoap genivia
gst-plugins-bad gstreamer freedesktop
gst-plugins-base gstreamer
gst-plugins-good gstreamer freedesktop
gst-plugins-ugly gstreamer
gstreamer gstreamer_project
gtk gnome
harfbuzz harfbuzz_project
hdf5 hdfgroup
hiredis redis redislabs
hunspell hunspell_project
hwloc open-mpi
hyperscan intel
icu icu-project:international_components_for_unicode unicode:international_components_for_unicode
iniparser ndevilla
jansson jansson_project
jasper jasper_project
krb5 mit mit:kerberos_5
lcms littlecms littlecms:little_cms
ldns nlnetlabs
libavif aomedia
libbpf libbpf_project
libbsd freedesktop
libcap libcap_project
libconfuse libconfuse_project
libcurl haxx haxx:curl curl
libde265 struktur
libdicom nih
libdwarf libdwarf_project
libevent libevent_project
libexif libexif_project
libffi libffi_project
libfuse libfuse_project
libgcrypt gnupg
libgit2 libgit2_project
libgsf gnome
libheif struktur
libid3tag libid3tag_project underbit
libidn gnu
libidn2 gnu
libiec61850 mz-automation
libjpeg ijg jpeg
libjxl libjxl_project
libmad underbit
libmaxminddb maxmind
libmediainfo mediaarea:mediainfo
libmicrohttpd gnu
libmodplug konstanty_bialkowski
libnghttp2 nghttp2:nghttp2
libpcap tcpdump
libplist libimobiledevice libplist_project
libressl openbsd
libsamplerate libsamplerate_project
libsass sass-lang
libsixel saitoha libsixel_project
libsndfile libsndfile_project mega-nerd
libsoup gnome
libsrtp cisco
libtasn1 gnu
libtirpc libtirpc_project
libtomcrypt libtom
libtommath libtom
libtorrent rasterbar_software arvidn
libucl vstakhov
libunwind libunwind_project
libvpx webmproject
libwebm webmproject
libwebp webmproject
libwebsockets warmcat
libxls libxls_project
libxml2 xmlsoft
libxpm x.org libxpm_project
libxslt xmlsoft
libyaml pyyaml
libyang cesnet
libzip nih
lief lief-project
lodepng lodev
log4cxx apache
loguru loguru_project
lunasvg sammycage
lz4 lz4_project yann_collet
lzo oberhumer:lzo2 oberhumer:liblzo2
matio matio_project
mbedtls arm:mbed_tls trustedfirmware:mbed_tls mbed-tls
md4c md4c_project
miniaudio mackron
miniupnpc miniupnp_project
minizip madler minizip_project zlib
minizip-ng zlib-ng
miniz miniz_project
mosquitto eclipse
mozjpeg mozilla
mujs artifex
nanosvg nanosvg_project
ncurses invisible-island gnu
netcdf unidata
nettle nettle_project
ngtcp2 nghttp2 tatsuhiro-t
nss mozilla mozilla:network_security_services
oniguruma oniguruma_project
onnx linuxfoundation
openblas openblas_project
openh264 cisco
openjpeg uclouvain
openusd pixar
opusfile xiph
orc apache
pango gnome
pcre2 pcre
pistache pistache_project
poco pocoproject
podofo podofo_project
poppler freedesktop
portaudio portaudio_project
protobuf google
protobuf-c protobuf-c_project
pupnp pupnp_project
qpdf qpdf_project
quazip quazip_project
quickjs quickjs_project bellard
rabbitmq-c rabbitmq-c_project
rapidjson tencent
readline gnu
readstat wizardmac
rply rply_project
rsync samba
sdl libsdl:simple_directmedia_layer libsdl:libsdl
sdl_image libsdl
sdl_ttf libsdl
serf serf_project
sfml sfml_project
shapelib osgeo
simdjson simdjson_project
snappy google
soci soci_project
soundtouch surina
spdlog gabime
sqlcipher zetetic
sqlite3 sqlite:sqlite
stb stb_project
tar gnu
tesseract tesseract_project
theora xiph
thrift apache
tinyexr tinyexr_project
tinygltf tinygltf_project
tinyobjloader tinyobjloader_project
tinyxml tinyxml_project
tinyxml2 tinyxml2_project
ulfius ulfius_project
uriparser uriparser_project
usrsctp usrsctp_project
uwebsockets uwebsockets_project
vorbis xiph.org:libvorbis
wasmtime bytecodealliance
wildmidi mindwerks
wt emweb webtoolkit
xapian-core xapian
xerces-c apache:xerces-c++
xlnt xlnt-community
xlsxio xlsxio_project
xmlsec xmlsec_project
xz_utils tukaani:xz
yajl yajl_project
yaml-cpp yaml-cpp_project
yasm tortall yasm_project
yyjson ibireme
zbar zbar_project
zeromq zeromq:libzmq
zstd facebook:zstandard
zydis zyantific
zziplib gdraheim zziplib_project
`

type vendorProduct struct{ vendor, product string }

var cpeIndex = func() map[string][]vendorProduct {
	m := map[string][]vendorProduct{}
	for _, line := range strings.Split(strings.TrimSpace(cpeNames), "\n") {
		f := strings.Fields(line)
		for _, n := range f[1:] {
			vendor, product, ok := strings.Cut(n, ":")
			if !ok {
				product = f[0]
			}
			m[f[0]] = append(m[f[0]], vendorProduct{vendor, product})
		}
	}
	return m
}()

var cpeSpecial = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

// CPEs returns the names of the library in the vulnerability databases, besides the Conan name.
func (r Ref) CPEs() []string {
	esc := func(s string) string { return cpeSpecial.ReplaceAllString(s, `\${0}`) }
	var out []string
	for _, n := range cpeIndex[r.Name] {
		out = append(out, "cpe:2.3:a:"+esc(n.vendor)+":"+esc(n.product)+":"+esc(r.Version)+":*:*:*:*:*:*:*")
	}
	return out
}
