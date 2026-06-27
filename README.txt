Attendance Desk Shared

This is the shared web version. One computer or server runs it, and everyone opens the same web address from their laptop.

Start:
1. Open this folder: outputs/attendance-shared
2. Run: node server.js
3. Open the address printed in the terminal.

On the same Wi-Fi or office network, employees can use the printed Network address, for example http://192.168.1.10:8080

For remote employees outside that network, deploy it to a Node.js hosting service so everyone can open the public HTTPS website. See DEPLOYMENT.txt.

Default admin password: admin123
Default employee passwords:
Employee 1: emp1
Employee 2: emp2
...
Employee 10: emp10

Admin can change every employee name, role, active status, and password from the Employees tab.

Shared data file:
outputs/attendance-shared/data/attendance-data.json

Use Backup regularly from Admin access.
