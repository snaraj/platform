FROM docker.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
ARG TARGETARCH
WORKDIR /packages

# Use Alpine's signed index and verify the complete compiler and runtime closure.
# A changed transitive input requires a reviewed update to the architecture lock.
COPY ${TARGETARCH}.sha256 /build.sha256
RUN apk fetch --no-cache --recursive gcc=15.2.0-r5 make=4.4.1-r4 musl-dev=1.2.6-r3 openssl-dev=3.5.10-r0 \
    && sha256sum *.apk > /resolved.sha256 \
    && diff -u /build.sha256 /resolved.sha256

# Install runtime packages with their own APK database, independent of build tools.
RUN --network=none apk add --no-network --no-cache ./*.apk \
    && apk --root /runtime --initdb --no-network --no-cache --no-scripts --keys-dir /etc/apk/keys add \
        ./musl-1.2.6-r3.apk ./libcrypto3-3.5.10-r0.apk ./libssl3-3.5.10-r0.apk \
    && cp /etc/alpine-release /etc/os-release /runtime/etc/ \
    && mkdir -p /runtime/usr/sbin /runtime/usr/share/licenses /runtime/tmp \
    && chmod 1777 /runtime/tmp

WORKDIR /source
ADD --checksum=sha256:ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039 https://nginx.org/download/nginx-1.30.9.tar.gz nginx.tar.gz
ADD --checksum=sha256:d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a https://distfiles.alpinelinux.org/distfiles/v3.24/musl-1.2.6.tar.gz musl.tar.gz
RUN wget -q -O openssl.LICENSE https://raw.githubusercontent.com/openssl/openssl/openssl-3.5.10/LICENSE.txt \
    && echo "7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a  openssl.LICENSE" | sha256sum -c - \
    && wget -q -O openssl.AUTHORS https://raw.githubusercontent.com/openssl/openssl/openssl-3.5.10/AUTHORS.md \
    && echo "b9f638dfc06b59c2d3b808186c3b30f713805a5db390f5b77b1703ac58acb83e  openssl.AUTHORS" | sha256sum -c -

# The mounted config declares FastCGI, SCGI and uWSGI temporary directories
# and explicitly turns proxy caching off. Keep the parsers for those directives.
RUN --network=none tar -xzf nginx.tar.gz \
    && tar -xOzf musl.tar.gz musl-1.2.6/COPYRIGHT > /runtime/usr/share/licenses/musl.COPYRIGHT \
    && install -m 644 openssl.LICENSE openssl.AUTHORS /runtime/usr/share/licenses/ \
    && cd nginx-1.30.9 \
    && install -m 644 LICENSE /runtime/usr/share/licenses/nginx.LICENSE \
    && ./configure --prefix=/etc/nginx --sbin-path=/usr/sbin/nginx \
        --pid-path=/tmp/nginx.pid --lock-path=/tmp/nginx.lock \
        --error-log-path=stderr --http-log-path=/dev/null \
        --with-cc-opt="-O2 -g0 -fstack-protector-strong -fPIE" --with-ld-opt="-pie -Wl,-z,relro,-z,now" \
        --with-http_ssl_module --with-http_v2_module \
        --without-pcre --without-http_rewrite_module --without-http_gzip_module \
        --without-http_charset_module --without-http_ssi_module --without-http_userid_module \
        --without-http_auth_basic_module --without-http_autoindex_module \
        --without-http_geo_module --without-http_map_module --without-http_split_clients_module \
        --without-http_referer_module --without-http_limit_conn_module --without-http_limit_req_module \
        --without-http_mirror_module --without-http_grpc_module --without-http_memcached_module \
        --without-http_empty_gif_module --without-http_browser_module \
        --without-http_upstream_hash_module --without-http_upstream_ip_hash_module \
        --without-http_upstream_least_conn_module --without-http_upstream_random_module \
        --without-http_upstream_sticky --without-http_upstream_zone_module \
    && make -j2 \
    && install -m 755 objs/nginx /runtime/usr/sbin/nginx \
    && chroot /runtime /usr/sbin/nginx -V 2> /runtime/usr/share/nginx-build.txt \
    && grep -Fx 'nginx version: nginx/1.30.9' /runtime/usr/share/nginx-build.txt

FROM scratch
COPY --from=build /runtime/ /
ENV PATH=/usr/sbin NGINX_VERSION=1.30.9
USER 101:101
STOPSIGNAL SIGQUIT
ENTRYPOINT ["nginx"]
CMD ["-c", "/etc/obsync-proxy/nginx.conf", "-g", "daemon off;", "-e", "/dev/null"]
