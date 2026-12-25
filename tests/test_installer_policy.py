"""Synthetic allowlist regressions. No signing credentials or APK payloads are used."""
import hashlib
import os
import tempfile
from unittest.mock import patch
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


RETRY_JOB = (' E: service (line=3)\n'
             '  A: android:name(1)=".DeskPushRetryJob"\n'
             '  A: android:exported(2)=false\n'
             '  A: android:permission(3)="android.permission.BIND_JOB_SERVICE"\n')


class RetryJobPolicy(unittest.TestCase):
 def test_retry_job_required_only_by_new_policy(self):
  old = tree(True)
  new = old + RETRY_JOB
  sign.check_notification_components(old, True, False)
  sign.check_notification_components(new, True, True)
  with self.assertRaises(ValueError):
   sign.check_notification_components(new, True, False)
  with self.assertRaises(ValueError):
   sign.check_notification_components(old, True, True)

 def test_retry_job_binding_and_exact_component_fail_closed(self):
  for job in [
   RETRY_JOB.replace('exported(2)=false', 'exported(2)=true'),
   RETRY_JOB.replace('  A: android:exported(2)=false\n', ''),
   RETRY_JOB.replace('  A: android:permission(3)="android.permission.BIND_JOB_SERVICE"\n', ''),
   RETRY_JOB.replace('android.permission.BIND_JOB_SERVICE', 'android.permission.INTERNET'),
   RETRY_JOB + '  A: android:permission(4)="android.permission.INTERNET"\n',
   RETRY_JOB + '  A: android:exported(4)=true\n',
   RETRY_JOB.replace('E: service', 'E: receiver'),
   RETRY_JOB.replace('.DeskPushRetryJob', '.UnreviewedRetryJob'),
   RETRY_JOB + RETRY_JOB,
  ]:
   with self.subTest(job=job), self.assertRaises(ValueError):
    sign.check_notification_components(tree(True) + job, True, True)

 def test_new_policy_keeps_existing_component_requirements(self):
  for altered in [
   tree(True).replace('".DeskPushService"', '".Unreviewed"'),
   tree(True).replace('com.google.android.c2dm.permission.SEND', 'android.permission.INTERNET'),
   tree(True).replace('ru.oktabrew.desk.mobile.update', 'unreviewed.authority'),
   tree(True).replace('android:allowBackup(1)=false', 'android:allowBackup(1)=true'),
  ]:
   with self.subTest(tree=altered), self.assertRaises(ValueError):
    sign.check_notification_components(altered + RETRY_JOB, True, True)

 def test_signing_entry_point_uses_version_21_boundary(self):
  class CheckedPolicy(Exception):
   pass
  with tempfile.TemporaryDirectory() as tmp:
   source = Path(tmp) / 'unsigned.apk'
   source.write_bytes(b'synthetic manifest validation input')
   for code in (14, 15, 20, 21, 22):
    manifest = tree(code >= 15) + (RETRY_JOB if code >= 21 else '')
    permissions = sign.PERMISSIONS | sign.FIREBASE_PERMISSIONS
    if code >= 15:
     permissions |= {'android.permission.REQUEST_INSTALL_PACKAGES'}
    badging = (f"package: name='{sign.PACKAGE}' versionCode='{code}' versionName='2.0.9'\n"
               + ''.join(f"uses-permission: name='{permission}'\n" for permission in sorted(permissions)))
    manifest += ' E: uses-permission (line=4)\n' * len(permissions)
    argv = ['sign.py', '--approved-sha256', sign.digest(source), '--cert-sha256', '0' * 64,
            '--version-name', '2.0.9', '--version-code', str(code), '--store', str(Path(tmp) / 'unused.p12'),
            str(source), str(Path(tmp) / 'signed.apk')]
    with self.subTest(code=code), patch.object(sys, 'argv', argv), \
         patch.dict(os.environ, {'ANDROID_BUILD_TOOLS_DIR': '/unused-sdk'}), \
         patch.object(sign, 'private_path', side_effect=lambda path: path), \
         patch.object(sign, 'signing_backend', return_value=([], [])), \
         patch.object(sign, 'run', side_effect=[badging.encode(), manifest.encode()]), \
         patch.object(sign, 'check_notification_components', side_effect=CheckedPolicy) as check:
     with self.assertRaises(CheckedPolicy):
      sign.main()
     check.assert_called_once_with(manifest, code >= 15, code >= 21)
