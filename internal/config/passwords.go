package config

import "strconv"

// Keep common candidates first. Expansion is deterministic and case-sensitive.
func buildDefaultPasswords(common []string) []string {
	passwords := append([]string{}, common...)
	passwords = append(passwords,
		"1234", "12345", "1234567", "12345678910", "1111", "11111", "11111111",
		"0000", "00000000", "121212", "112233", "11223344", "12344321", "123654",
		"6666", "66666666", "777777", "8888", "888888", "88888888", "999999",
		"qwerty", "qwerty123", "qwertyuiop", "qazwsx", "qazwsxedc", "1q2w3e4r",
		"1qaz2wsx3edc", "!QAZ@WSX", "!QAZ@WSX#EDC", "zxcvbnm", "asdfgh",
		"abc123!", "abcd1234", "abcd1234!", "a12345678", "a123456789", "A123456",
		"A123456!", "Aa123456@", "Aa123456.", "Aa12345678", "Aa12345678!",
		"Password1", "Password1!", "Password123", "Password123!", "password1",
		"password123", "password123!", "P@ssword", "P@ssword1", "P@ssword1!",
		"P@ssw0rd1", "P@ssw0rd123", "P@ssw0rd123!", "Passw0rd!", "Passw0rd123!",
		"Welcome", "welcome", "Welcome1", "Welcome1!", "welcome123", "Welcome123!",
		"Changeme", "changeme", "Changeme123!", "ChangeMe", "ChangeMe123!",
		"default", "secret", "letmein", "login", "guest", "guest123", "public", "private",
		"admin1", "admin1234", "admin12345", "admin123456", "Admin123", "Admin123!",
		"Admin123456", "Admin123456!", "Admin@123456", "admin@123456", "admin!@#",
		"root123", "root123456", "root@123", "root@123456", "toor", "raspberry",
		"ubuntu", "centos", "kali", "linux", "linux123", "redhat", "debian",
		"oracle", "oracle123", "oracle@123", "Oracle123", "Oracle123!", "manager",
		"change_on_install", "tiger", "scott", "sys", "sys123", "sys123456", "system123",
		"sa", "sa123", "sa@123", "sa123456!", "sqlserver", "sql123456", "mssql",
		"mysql", "mysql123", "mysql@123", "MySQL123!", "postgres", "postgres123",
		"postgresql", "postgres@123", "redis", "redis123", "redis@123", "foobared",
		"mongodb", "mongo", "mongo123", "mongodb123", "elastic", "elastic@123",
		"elasticsearch", "changethis", "cassandra", "couchbase", "memcached",
		"rabbitmq", "rabbitmq123", "activemq", "activemq123", "kafka", "zookeeper",
		"tomcat", "tomcat123", "s3cret", "weblogic", "weblogic1", "weblogic123",
		"Weblogic123", "Weblogic123!", "jboss", "wildfly", "jetty", "nacos", "nacos123",
		"jenkins", "jenkins123", "grafana", "zabbix", "zabbix123", "appliance",
		"vmware", "vmware123", "VMware1!", "VMware123!", "vagrant", "vnc", "vnc123",
		"cisco", "cisco123", "enable", "huawei", "Huawei@123", "Huawei@12345",
		"H3C", "H3c@123", "ruijie", "Ruijie@123", "netadmin", "network", "switch",
		"ftp", "ftp123", "ftpuser", "anonymous", "backup", "backup123", "support",
		"support123", "service", "service123", "supervisor", "superuser", "administrator",
		"Administrator", "Administrator123!", "Administrator@123", "test1", "test123456",
		"demo", "demo123", "dev", "dev123", "testing", "qweasd", "qweasd123",
		"{user}12", "{user}1234", "{user}12345", "{user}123456", "{user}123!",
		"{user}123456!", "{user}@123456", "{user}!123", "{user}888", "{user}666",
		"{user}!@#", "{user}123!@#", "{user}_123456", "{user}.123", "{user}01",
	)
	for year := 2020; year <= 2027; year++ {
		y := strconv.Itoa(year)
		for _, prefix := range []string{"{user}", "admin", "Admin", "root", "Password", "P@ssw0rd", "Welcome", "Test"} {
			passwords = append(passwords, prefix+y, prefix+"@"+y, prefix+y+"!", prefix+"@"+y+"!")
		}
	}
	return dedupStrings(passwords)
}
