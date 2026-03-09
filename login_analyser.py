def analyse_logs(logs: list):
    total_attempts = len(logs)
    report = {
        "total_attempts" : total_attempts,
        "successful_logins" : 0,
        "failed_logins" : 0,
        "unique_users" : 0,
        "most_targeted_user" : None,
        "most_common_password" : None,
        "compromised_accounts" : None,
        "brute_force_ips" : None
    }

    def print_report():
        print("Breach Analysis Report")
        print("----------------------")
        print(f"Total attempts: {report['total_attempts']}")
        print(f"Successful logins: {report['successful_logins']}")
        print(f"Failed logins: {report['failed_logins']}")
        print(f"Unique users {report['unique_users']}")
        print(f"Most targeted user: {report['most_targeted_user']}")
        print(f"Most common password: {report['most_common_password']}")
        print(f"Compromised accounts: {report['compromised_accounts']}")
        print(f"Brute force IPs: {report['brute_force_ips']}")

    if total_attempts == 0:
        print_report()
        return

    def get_login_status():
        for ip, username, password, status in logs:
            if status == "success":
                report["successful_logins"] += 1
            else:
                report["failed_logins"] += 1

    def get_unique_user_count():
        unique_users = set()

        for ip, username, password, status in logs:
            unique_users.add(username)

        report["unique_users"] = len(unique_users)

    def get_most_targeted_user():
        user_attempts_count = {}

        for ip, username, password, status in logs:
            if username not in user_attempts_count:
                user_attempts_count[username] = 1
            else:
                user_attempts_count[username] += 1

        most_targeted_user = max(user_attempts_count, key=user_attempts_count.get)
        report["most_targeted_user"] = most_targeted_user

    def get_most_common_password():
        password_count = {}

        for ip, username, password, status in logs:
            if password not in password_count:
                password_count[password] = 1
            else:
                password_count[password] += 1

        most_common_password = max(password_count, key=password_count.get)
        report["most_common_password"] = most_common_password

    def get_compromised_accounts():
        user_fails = {}
        compromised_accounts = []

        for ip, username, password, status in logs:
            if username not in user_fails:
                user_fails[username] = 0
                if status == "failed":
                    user_fails[username] += 1
            else:
                if status == "failed":
                    user_fails[username] += 1
                else:
                    if user_fails[username] >= 2 and username not in compromised_accounts:
                        compromised_accounts.append(username)

             
        if len(compromised_accounts) == 0:
            report["compromised_accounts"] = None
        else:
            report["compromised_accounts"] = compromised_accounts

    def get_brute_force_ips():
        ip_fail_count = {}
        brute_force_ips =[]

        for ip, username, password, status in logs:
            if ip not in ip_fail_count:
                ip_fail_count[ip] = 0
                if status == "failed":
                    ip_fail_count[ip] += 1
            else:
                if status == "failed":
                    ip_fail_count[ip] += 1
        
        for ip in ip_fail_count:
            if ip_fail_count[ip] >= 5:
                brute_force_ips.append(ip)

        if len(brute_force_ips) == 0:
            report["brute_force_ips"] = None
        else:
            report["brute_force_ips"] = brute_force_ips


    get_login_status()
    get_unique_user_count()
    get_most_targeted_user()
    get_most_common_password()
    get_compromised_accounts()
    get_brute_force_ips()
    print_report()

login_attempts = [
    
]
 
analyse_logs(login_attempts)