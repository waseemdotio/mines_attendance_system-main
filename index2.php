<?php
// Entry point. It only loads login.php, so the browser address never has to show
// the name "login.php" (the address is  .../folder/index2.php?q=<encrypted token>).
require __DIR__ . '/login.php';
