"""Isolated 99.0.0 host. Neither trust roots nor test binary leave the temporary directory."""
import hashlib,json,os,shutil,subprocess,tempfile
from pathlib import Path
here=Path(__file__).resolve().parent
root=here.parents[1]
host=root/"pishoo"
env={k:v for k,v in os.environ.items() if not k.startswith(("DHTTP_","PISHOO_"))}
env.update(CARGO_NET_OFFLINE="true",RUSTUP_TOOLCHAIN="1.97.1",CARGO_PROFILE_DEV_DEBUG="0",CARGO_PROFILE_TEST_DEBUG="0",
           RESIDENT_WAZ=str(root/"output/counter/build"))
def call(args,cwd=host,**opts):
    return subprocess.run(args,cwd=cwd,env=env,check=True,**opts)
def digest(path):return hashlib.file_digest(path.open("rb"),"sha256").hexdigest()
def driver():
    p=call(["cargo","test","--locked","--lib","--no-run","--message-format=json-render-diagnostics"],stdout=subprocess.PIPE)
    exe,=[Path(row["executable"]) for line in p.stdout.splitlines() if (row:=json.loads(line)).get("executable")]
    print("client",exe,digest(exe),flush=True)
    return exe
def stage(tmp):
    dest=tmp/"pishoo"
    shutil.copytree(host/"src",dest/"src")
    (dest/"wit").symlink_to(host/"wit")
    (dest/"vendor").symlink_to(host/"vendor")
    for file in ["Cargo.toml","Cargo.lock"]:
        raw=(host/file).read_text()
        key='name = "pishoo"\nversion' if file=="Cargo.lock" else 'version'
        before=key+' = "0.9.5"'
        assert raw.count(before)==1
        raw=raw.replace(before,key+' = "99.0.0"')
        if file=="Cargo.toml":
            raw=raw.replace('[dev-dependencies]\nqdns = "0.9.1"\nqprotocol = "0.8.0"', 'qdns = "0.9.1"\nqprotocol = "0.8.0"\n[dev-dependencies]')
        (dest/file).write_text(raw)
    signing=dest/"src/package/signing.rs"
    signing.write_text(signing.read_text().replace("dhttp::DHTTP_ROOT_CA_DER",'include_bytes!("../../../anchor.der").as_slice()'))
    run=dest/"src/server/run.rs"
    assert run.read_text().count("dhttp::init().await?;")==1
    run.write_text((here/"loopback.rs").read_text()+"\n"+run.read_text().replace('//!','//').replace("dhttp::init().await?;",'''
    dhttp::init().await?;
    let home=IdentityHome::load(scope).unwrap();
    qtls::RootCerts::set([dhttp::CertificateDer::from(std::fs::read(home.join("ca.der"))?)]).unwrap();
    let address=std::env::var("RESIDENT_STORE").unwrap().parse().unwrap();
    qdns::NameService::add(Arc::new(Registry(EndpointAddr::direct(address))));
    let peer=qprotocol::Dock::global().ephemeral_socket("127.0.0.1:0".parse().unwrap()).unwrap();
    std::fs::write(home.join("ready"),peer.socket().address().to_string())?;
    '''))
    # Compile in a temporary target name and remove the test executable from the shared target.
    manifest=dest/"Cargo.toml"
    manifest.write_text(manifest.read_text().replace('default-run = "pishoo"','default-run = "resident-host"').replace('[[bin]]\nname = "pishoo"','[[bin]]\nname = "resident-host"'))
    call(["cargo","build","--locked","--target-dir",host/"target","--bin","resident-host"],dest)
    binary=tmp/"resident-host"
    shutil.move(host/"target/debug/resident-host",binary)
    call([binary,"--version"])
    print("host",binary,digest(binary),flush=True)
    return binary

if __name__=="__main__":
    client=driver()
    with tempfile.TemporaryDirectory(prefix="resident-",dir=host/"target") as private:
        tmp=Path(private)
        env.update(RESIDENT_ROOT=private,DHTTP_HOME=str(tmp/".dhttp"))
        def test(name):call([client,"--ignored","--exact","server::tests::network::resident::"+name,"--nocapture"])
        test("prepare_resident")
        binary=stage(tmp)
        env["RESIDENT_BINARY_SHA"]=digest(binary)
        for phase in ["first","upgrade","disabled","reinstall","batch","faults","network"]:
            assert digest(binary)==env["RESIDENT_BINARY_SHA"]
            env["RESIDENT_PHASE"]=phase
            test("exercise_resident")
        active={}
        starts=cleaned=0
        for line in (tmp/".dhttp/log/error.log").read_text().splitlines():
            if "worker::supervisor: worker " not in line:
                continue
            event,fields=line.split(", package: ")
            package,version,run=fields.split(", ")
            token=(version,run)
            if event.endswith("reserved"):
                assert package not in active, (active,line)
                active[package]=token
            elif event.endswith("entered"):
                assert active[package]==token
                starts+=1
            elif event.endswith("cleanup complete"):
                assert active.pop(package)==token
                cleaned+=1
        assert not active and starts>0 and cleaned>=starts
        print(f"PASS {starts} entries, {cleaned} cleanups, no overlapping reservations")
