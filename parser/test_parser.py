from parser import parse_syslog, parse_windows

line = "Nov 30 10:15:32 server1 sshd[1234]: Failed password for admin from 192.168.1.50 port 22 ssh2"
print(parse_syslog(line))

print(parse_windows({"EventID": 4625, "Computer": "WIN-PC",
                     "TargetUserName": "admin", "IpAddress": "10.0.0.5"}))