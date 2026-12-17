FROM ubuntu:24.04
RUN apt-get -o Acquire::Retries=3 update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    apache2 libapache2-mod-php8.3 php8.3-cli php8.3-pgsql php8.3-mbstring php8.3-bcmath php8.3-gd \
    php8.3-xml php8.3-curl php8.3-ldap php8.3-intl php8.3-zip locales fonts-dejavu-core ca-certificates \
    && rm -rf /var/lib/apt/lists/* && rm -f /var/www/html/index.html \
    && localedef -i en_US -f UTF-8 en_US.UTF-8 && localedef -i ru_RU -f UTF-8 ru_RU.UTF-8 \
    && printf '%s\n' 'post_max_size=32M' 'max_execution_time=300' 'max_input_time=300' 'max_input_vars=10000' 'memory_limit=256M' 'date.timezone=Europe/Moscow' 'expose_php=Off' > /etc/php/8.3/apache2/conf.d/99-zabbix.ini
COPY ui/ /var/www/html/
COPY deploy/remote-desktop/storage/web.php /var/www/html/conf/zabbix.conf.php
COPY deploy/remote-desktop/storage/web.conf /etc/apache2/conf-enabled/zabbix.conf
COPY deploy/remote-desktop/storage/web.sh /usr/local/bin/web.sh
RUN php -l /var/www/html/conf/zabbix.conf.php && apache2ctl configtest
ENTRYPOINT ["/bin/sh", "/usr/local/bin/web.sh"]
