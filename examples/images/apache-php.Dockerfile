# syntax=docker/dockerfile:1

# Apache, with PHP through FastCGI. Everything runs as an unprivileged user, so
# it listens on port 8080 and only writes to /tmp.

FROM alpine:3
RUN apk add --no-cache apache2 apache2-proxy php84-fpm && \
    echo 'web:x:1000:1000::/tmp:/sbin/nologin' >> /etc/passwd && \
    echo 'web:x:1000:' >> /etc/group
COPY --link apache-php/httpd.conf /etc/apache2/httpd.conf
COPY --link apache-php/php-fpm.conf /etc/php84/php-fpm.conf
COPY --link --chmod=755 apache-php/start /usr/local/bin/start
COPY --link apache-php/www /srv/www
