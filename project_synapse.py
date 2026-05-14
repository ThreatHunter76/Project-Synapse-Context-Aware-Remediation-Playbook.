import logging
import time

logging.basicConfig(level=logging.INFO)

# =====================================================
# MOCK IDENTITY API
# =====================================================

class Identity_API:

    @staticmethod
    def Get_Active_Sessions(key_id):

        return [

            {
                "session_id": "S001",
                "ip": "192.168.1.20",
                "user_agent": "App-Server-v2",
                "app_name": "Billing-Service"
            },

            {
                "session_id": "S002",
                "ip": "45.22.11.90",
                "user_agent": "Python-Requests/2.31",
                "app_name": "Reporting-Service"
            },

            {
                "session_id": "S003",
                "ip": "10.0.0.5",
                "user_agent": "curl/7.68",
                "app_name": "Core-Banking"
            }

        ]

    @staticmethod
    def Tag_Session_As_Malicious(session_id):

        logging.warning(
            f"[HONEYTOKEN] Session {session_id} redirected"
        )

    @staticmethod
    def Freeze_Account(key_id):

        print(
            f"[FREEZE] Account {key_id} frozen due to security risk"
        )

    @staticmethod
    def Rotate_Key(key_id):

        print(f"[ROTATION] Attempting rotation for {key_id}")

        # SIMULATED FAILURE
        raise Exception(
            "500 Internal Server Error"
        )

        # SUCCESS VERSION
        # return {
        #     "new_key": "NEW-ROTATED-KEY-123"
        # }


# =====================================================
# MOCK ASSET INVENTORY API
# =====================================================

class Asset_Inventory_API:

    @staticmethod
    def Check_IP_Context(ip):

        internal_ips = [
            "192.168.1.20",
            "10.0.0.5"
        ]

        if ip in internal_ips:
            return "Known_Internal"

        return "Unknown_External"

    @staticmethod
    def Get_App_Criticality(app_name):

        criticality_map = {

            "Core-Banking": "P1",
            "Billing-Service": "P2",
            "Reporting-Service": "P4"
        }

        return criticality_map.get(
            app_name,
            "P4"
        )


# =====================================================
# MOCK NOTIFICATION API
# =====================================================

class Notification_API:

    @staticmethod
    def Prompt_App_Owner(app_name):

        print(
            f"[SLACK] Approval request sent for {app_name}"
        )

    @staticmethod
    def Alert_SOC(message):

        print(
            f"[SOC ALERT] {message}"
        )


# =====================================================
# SUSPICIOUS USER AGENTS
# =====================================================

SUSPICIOUS_USER_AGENTS = [

    "Python-Requests",
    "curl",
    "wget"

]


# =====================================================
# TRIAGE ENGINE
# =====================================================

def triage_sessions():

    sessions = Identity_API.Get_Active_Sessions(
        "TEST-KEY"
    )

    unknown_external_count = 0

    print("\n--- TRIAGE START ---\n")

    for session in sessions:

        ip = session["ip"]
        ua = session["user_agent"]
        session_id = session["session_id"]

        context = Asset_Inventory_API.Check_IP_Context(ip)

        if context == "Unknown_External":

            unknown_external_count += 1

            Identity_API.Tag_Session_As_Malicious(
                session_id
            )

            print(
                f"[ALERT] External attacker detected: {ip}"
            )

        elif any(
            bad in ua
            for bad in SUSPICIOUS_USER_AGENTS
        ):

            print(
                f"[WARNING] Suspicious internal activity: {session_id}"
            )

        else:

            print(
                f"[OK] Normal session: {session_id}"
            )

        if unknown_external_count > 5:

            print("\nTHREAT THRESHOLD BREACHED")

            Identity_API.Freeze_Account(
                "GLOBAL-KEY"
            )

            return

    print("\n--- TRIAGE COMPLETE ---")

    print(
        f"Unknown external sources: {unknown_external_count}"
    )


# =====================================================
# SAFE ROTATION ENGINE
# =====================================================

def safe_rotate_key():

    previous_key = "GLOBAL-KEY"

    try:

        result = Identity_API.Rotate_Key(
            previous_key
        )

        print(
            f"[SUCCESS] New key generated: {result['new_key']}"
        )

    except Exception as error:

        print(
            f"[ERROR] Rotation failed: {error}"
        )

        rollback(previous_key)


# =====================================================
# ROLLBACK LOGIC
# =====================================================

def rollback(previous_key):

    print(
        f"[ROLLBACK] Restoring previous key: {previous_key}"
    )

    Notification_API.Alert_SOC(
        "Rollback executed after failed rotation"
    )


# =====================================================
# PHASED ROTATION ENGINE
# =====================================================

def phased_rotation():

    sessions = Identity_API.Get_Active_Sessions(
        "TEST-KEY"
    )

    processed_apps = set()

    print("\n--- PHASED ROTATION START ---\n")

    for session in sessions:

        app_name = session["app_name"]

        if app_name in processed_apps:
            continue

        processed_apps.add(app_name)

        criticality = (
            Asset_Inventory_API.Get_App_Criticality(
                app_name
            )
        )

        print(
            f"[INFO] {app_name} classified as {criticality}"
        )

        # ======================================
        # P1 CRITICAL
        # ======================================

        if criticality == "P1":

            Notification_API.Prompt_App_Owner(
                app_name
            )

            print(
                "[WAITING] Waiting for approval..."
            )

            time.sleep(2)

            approval_received = False

            if approval_received:

                safe_rotate_key()

            else:

                print(
                    f"[ESCALATION] No approval for {app_name}"
                )

        # ======================================
        # P4 LOW RISK
        # ======================================

        elif criticality == "P4":

            print(
                f"[AUTO] Auto-rotating for {app_name}"
            )

            safe_rotate_key()

        else:

            print(
                f"[INFO] Manual review required for {app_name}"
            )

    print("\n--- ROTATION COMPLETE ---")


# =====================================================
# RUN PLAYBOOK
# =====================================================

triage_sessions()

phased_rotation()