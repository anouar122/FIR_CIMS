#!/bin/sh
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do
  D=$(date +"%b %d %H:%M:%S")
  echo "$D wazuh-manager sshd[100$i]: Invalid user fakeadmin from 203.0.113.42 port 54321 ssh2" >> /var/log/auth.log
  echo "Injecting: $D (fakeadmin)"
  sleep 0.2
done
