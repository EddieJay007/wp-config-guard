<?php
// Illustrates settings managed through environment variables. Not for production use as-is.
define('WP_DEBUG', false);
define('WP_DEBUG_DISPLAY', false);
define('DISALLOW_FILE_EDIT', true);
// Only enable this after configuring HTTPS correctly on the deployment.
define('FORCE_SSL_ADMIN', true);
define('DB_PASSWORD', getenv('WORDPRESS_DB_PASSWORD'));
define('AUTH_KEY', getenv('WORDPRESS_AUTH_KEY'));
