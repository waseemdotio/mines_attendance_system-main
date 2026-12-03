# Use the official PHP image with Apache
FROM php:8.2-apache

# Set working directory
WORKDIR /var/www/html

# Set timezone
ENV TZ=Asia/Karachi
RUN echo "Asia/Karachi" > /etc/timezone && dpkg-reconfigure -f noninteractive tzdata

# Install required system dependencies
RUN apt-get update && apt-get install -y \
    libzip-dev unzip cron \
    && docker-php-ext-install zip mysqli pdo pdo_mysql \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Enable Apache mod_rewrite
RUN a2enmod rewrite

# Install Composer (for PHPMailer)
COPY --from=composer:latest /usr/bin/composer /usr/bin/composer

# Install PHPMailer using Composer
RUN composer require phpmailer/phpmailer

# Copy project files to the container
COPY . /var/www/html

# Set proper permissions
RUN chown -R www-data:www-data /var/www/html

# Copy crontab file and set up cron
COPY crontab /etc/cron.d/custom-cron
RUN chmod 0644 /etc/cron.d/custom-cron && crontab /etc/cron.d/custom-cron

# Start Apache and cron in the foreground
CMD service cron start && apache2-foreground
