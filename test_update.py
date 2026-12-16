import plistlib, struct, tempfile, unittest, zipfile
from pathlib import Path
from update import select_asset, macho_entitlements, inspect_ipa, validate, PROJECTS

class Tests(unittest.TestCase):
    def test_selection(self):
        for name,_,_,pattern in PROJECTS:
            modern = {'name':name+('_1.2.2_YouTube_21.50.4.ipa' if name=='YTKACE' else '_0.1.4_YouTubeMusic_9.50.2.ipa')}
            legacy={'name':'YTKACE_1.2.2_YouTube_iOS16_21.33.6.ipa'}
            self.assertEqual(select_asset([modern,legacy],pattern),modern)
            with self.assertRaises(ValueError): select_asset([modern,modern],pattern)
    def test_macho(self):
        xml=plistlib.dumps({'get-task-allow':True})
        blob=struct.pack('>II',0xfade7171,len(xml)+8)+xml
        sig=struct.pack('>IIIII',0xfade0cc0,len(blob)+20,1,5,20)+blob
        macho=struct.pack('<8I',0xfeedfacf,0,0,0,1,16,0,0)+struct.pack('<4I',0x1d,16,48,len(sig))+sig
        self.assertEqual(macho_entitlements(macho),{'get-task-allow'})
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'test.ipa'
            with zipfile.ZipFile(path,'w') as z:
                z.writestr('Payload/Test.app/Info.plist',plistlib.dumps({'CFBundleIdentifier':'test.app','CFBundleExecutable':'Test','NSCameraUsageDescription':'Camera'}))
                z.writestr('Payload/Test.app/Test',macho)
            _, p=inspect_ipa(path,'test.app')
            self.assertEqual(p,{'entitlements':['get-task-allow'],'privacy':{'NSCameraUsageDescription':'Camera'}})
            with self.assertRaises(ValueError): inspect_ipa(path,'wrong')
    def test_duplicate(self):
        with self.assertRaises(ValueError): validate([{'bundleIdentifier':PROJECTS[0][2]}]*2)
if __name__=='__main__': unittest.main()
