"""Synthetic allowlist regressions. No signing credentials or APK payloads are used."""
import hashlib
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import sign
import mobile

COMPONENTS=[
 ('activity','.DeskActivity','true',''),('activity','.DeskPermissionSettings','true',''),
 ('activity','.DeskPushActivity','true',''),('activity','.DeskWebActivity','false',''),
 ('activity','com.google.androidbrowserhelper.trusted.FocusActivity','false',''),
 ('activity','com.google.androidbrowserhelper.trusted.NotificationPermissionRequestActivity','false',''),
 ('provider','.CameraFiles','false',''),('service','.DeskNotifications','true',''),
 ('service','.DeskPushService','false',''),('service','com.google.firebase.components.ComponentDiscoveryService','false',''),
 ('receiver','com.google.firebase.iid.FirebaseInstanceIdReceiver','true','com.google.android.c2dm.permission.SEND'),
 ('service','com.google.android.datatransport.runtime.scheduling.jobscheduling.JobInfoSchedulerService','false','android.permission.BIND_JOB_SERVICE'),
 ('receiver','com.google.android.datatransport.runtime.scheduling.jobscheduling.AlarmManagerSchedulerBroadcastReceiver','false',''),
 ('service','com.google.android.datatransport.runtime.backends.TransportBackendDiscovery','false','')]
def tree(installer=False):
 text=' E: application (line=1)\n  A: android:allowBackup(1)=false\n  A: android:usesCleartextTraffic(2)=false\n'
 components=COMPONENTS+([('activity','.MobileUpdateActivity','true',''),('activity','.MobileInstallerActivity','false',''),('provider','.MobileUpdateFiles','false','')] if installer else [])
 for kind,name,exported,permission in components:
  text+=f' E: {kind} (line=2)\n  A: android:name(1)="{name}"\n  A: android:exported(2)={exported}\n'
  if permission:text+=f'  A: android:permission(3)="{permission}"\n'
  if name=='.MobileUpdateFiles':text+='  A: android:authorities(4)="ru.oktabrew.desk.mobile.update" (Raw: "ru.oktabrew.desk.mobile.update")\n  A: android:grantUriPermissions(5)=true\n'
 return text
class InstallerPolicy(unittest.TestCase):
 def test_old_policy_and_new_policy_are_separate(self):
  sign.check_notification_components(tree(),False)
  sign.check_notification_components(tree(True),True)
  with self.assertRaises(ValueError):sign.check_notification_components(tree(True),False)
  with self.assertRaises(ValueError):sign.check_notification_components(tree(),True)
 def test_installer_components_and_file_authority_fail_closed(self):
  for altered in [tree(True).replace('".MobileInstallerActivity"\n  A: android:exported(2)=false','".MobileInstallerActivity"\n  A: android:exported(2)=true'),
                  tree(True).replace('ru.oktabrew.desk.mobile.update','unreviewed.authority'),
                  tree(True).replace('android:grantUriPermissions(5)=true','android:grantUriPermissions(5)=false'),
                  tree(True)+' E: activity (line=3)\n  A: android:name(1)=".Unreviewed"\n  A: android:exported(2)=true\n']:
   with self.assertRaises(ValueError):sign.check_notification_components(altered,True)
 def test_reviewed_signer_pin_matches(self):
  self.assertEqual(hashlib.sha256((Path(__file__).resolve().parents[1]/'tools/sign.py').read_bytes()).hexdigest(),mobile.PINNED_SIGN_TOOL)
