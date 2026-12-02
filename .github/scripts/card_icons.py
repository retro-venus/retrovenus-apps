"""Build card icons from verified public release files without launching the apps."""
import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
import struct
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zipfile import ZipFile, is_zipfile

from PIL import Image
import pefile

RELEASES = "https://github.com/retro-venus/retrovenus-apps/releases/download/"
MAX_ICON = 16 * 1024 * 1024
HEADERS = {"User-Agent": "Retrovenus-App-Card-Icons", "Accept-Encoding": "identity"}

class AssetRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urlsplit(newurl)
        if u.scheme != "https" or u.hostname not in {"release-assets.githubusercontent.com", "objects.githubusercontent.com"} or u.username or u.port not in (None, 443):
            raise ValueError("Unexpected release asset redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def download(opener, url, target, size, expected):
    digest = hashlib.sha256()
    count = 0
    with opener.open(Request(url, headers=HEADERS), timeout=90) as response, target.open("wb") as out:
        while block := response.read(1024 * 1024):
            count += len(block)
            if count > size:
                raise ValueError("Unexpected release size")
            out.write(block)
            digest.update(block)
    if count != size or digest.hexdigest() != expected:
        raise ValueError("Public release does not match its catalog digest")

def raster(data):
    if len(data) > MAX_ICON:
        raise ValueError("Oversize icon")
    with Image.open(BytesIO(data)) as source:
        if source.format == "ICO":
            frame = max(source.ico.sizes(), key=lambda s: s[0] * s[1])
            source = source.ico.getimage(frame)
        elif source.format not in ("PNG","ICNS","WEBP","JPEG"):
            raise ValueError("Unsupported icon encoding")
        if max(source.size)>4096:
            raise ValueError("Oversize icon dimensions")
        rgba = source.convert("RGBA")
        if not rgba.getchannel("A").getbbox():
            raise ValueError("Empty icon")
        rgba.thumbnail((256,256), Image.Resampling.LANCZOS)
        return rgba

def pe_icon(path):
    with pefile.PE(str(path), fast_load=True) as pe:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
        if not root: return None
        kinds = {node.id: node.directory.entries for node in root.entries if node.id in (3,14)}
        if not kinds.get(14) or not kinds.get(3): return None
        def read(node):
            row = node.directory.entries[0].data.struct
            if not 0 < row.Size <= MAX_ICON: raise ValueError("Invalid icon resource size")
            return pe.get_data(row.OffsetToData, row.Size)
        group = read(kinds[14][0])
        reserved, kind, count = struct.unpack_from("<HHH",group)
        if (reserved,kind)!=(0,1) or not 0 < count <= 256 or len(group)<6+14*count:
            raise ValueError("Invalid primary Windows icon group")
        images = {n.id:n for n in kinds[3]}
        header, frames = bytearray(group[:6]), bytearray()
        for width,height,colors,unused,planes,bpp,length,ident in struct.iter_unpack("<BBBBHHIH",group[6:6+14*count]):
            if length + len(frames) > MAX_ICON: raise ValueError("Oversize icon group")
            image = read(images[ident])
            if len(image)!=length: raise ValueError("Incomplete icon frame")
            offset = 6 + count*16 + len(frames)
            header.extend(struct.pack("<BBBBHHII",width,height,colors,unused,planes,bpp,length,offset))
            frames.extend(image)
        return raster(header+frames)

def member_name(member):
    return PurePosixPath(member.filename.replace("\\","/")).name.casefold()

def read_member(z, member, limit):
    if member.file_size > limit: raise ValueError("Package member is too large")
    with z.open(member) as f:
        data = f.read(limit+1)
    if len(data)!=member.file_size: raise ValueError("Invalid package member size")
    return data

def archive_icon(path, ident, tmp, depth=0):
    with ZipFile(path) as z:
        items = [m for m in z.infolist() if not m.is_dir() and not m.filename.startswith("__MACOSX/")]
        if len(items)>20000: raise ValueError("Too many package members")
        items.sort(key=lambda m:(len(PurePosixPath(m.filename).parts), m.filename.casefold()))
        names = ("card-icon.png","card-icon.ico",ident+".ico",ident+".png","app-icon.ico","app-icon.png","icon.ico","icon.png","app.icns")
        for name in names:
            for item in items:
                if member_name(item)==name:
                    return raster(read_member(z,item,MAX_ICON))
        # MSIX app-list logos, including the high-resolution scale/target-size variants.
        if path.suffix.lower() in (".msix",".appx"):
            import xml.etree.ElementTree as ET
            manifest = next((m for m in items if member_name(m)=="appxmanifest.xml"), None)
            if manifest:
                root = ET.fromstring(read_member(z,manifest,2*1024*1024))
                names = [node.get("Square44x44Logo") or node.get("Square150x150Logo") for node in root.iter() if node.tag.rsplit("}",1)[-1]=="VisualElements"]
                for name in filter(None,names):
                    logo=PurePosixPath(name.replace("\\","/")).with_suffix("").as_posix().casefold()
                    variants=[m for m in items if re.fullmatch(re.escape(logo)+r"(?:[._][^/]*)?\.png",m.filename.replace("\\","/").casefold())]
                    if variants:
                        return max((raster(read_member(z,m,MAX_ICON)) for m in variants),key=lambda im: im.width*im.height)
        executables=[m for m in items if member_name(m).endswith(".exe")]
        named=[m for m in executables if member_name(m)==ident+".exe"]
        selected=named[:1] or (executables if len(executables)==1 else [])
        if selected:
            child=tmp/"embedded.exe"
            with z.open(selected[0]) as src, child.open("wb") as dst:
                if selected[0].file_size>512*1024*1024: raise ValueError("Embedded executable is too large")
                import shutil
                shutil.copyfileobj(src,dst,1024*1024)
            return pe_icon(child)
        if depth==0 and path.suffix.lower() in (".msixbundle",".appxbundle"):
            for m in items:
                if member_name(m).endswith((".msix",".appx")) and "resource" not in member_name(m):
                    child=tmp/("embedded"+PurePosixPath(member_name(m)).suffix)
                    child.write_bytes(read_member(z,m,256*1024*1024))
                    result=archive_icon(child,ident,tmp,depth+1)
                    if result: return result
    return None

def companion(opener, base):
    for name in ("card-icon.png", "card-icon.ico"):
        try:
            with opener.open(Request(base + name,headers=HEADERS),timeout=35) as res:
                return raster(res.read(MAX_ICON+1))
        except HTTPError as err:
            if err.code!=404: raise
    return None

def render(app, row, output, opener):
    digest = row["sha256"]
    version = row["version"]
    filename = row["filename"]
    if not (re.fullmatch(r"[\w][\w-]{0,79}", app) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,63}",version)
            and re.fullmatch(r"[0-9a-f]{64}",digest) and re.fullmatch(re.escape(app)+r"\.[a-zA-Z0-9]{1,12}",filename)):
        raise ValueError("Invalid release identity")
    base = RELEASES + quote(app+"-v"+version+"-"+digest[:12],safe="-_.") + "/"
    url = base + quote(filename,safe="-_.") + "?download=1"
    if url != row["url"]: raise ValueError("Unexpected release URL")
    target = output/(digest+".png")
    if target.is_file():
        with Image.open(target) as im: im.verify()
        return
    with TemporaryDirectory() as temp:
        tmp=Path(temp)
        package=tmp/filename
        download(opener,url,package,int(row["size"]),digest)
        image=None
        if package.suffix.lower()==".exe":
            image=pe_icon(package)
        elif is_zipfile(package):
            image=archive_icon(package,app.casefold(),tmp)
        if image is None:
            image=companion(opener,base)
        if image is None: raise ValueError("Include an identifiable app icon or attach card-icon.png to this release")
        staged=target.with_suffix(".tmp")
        try:
            image.save(staged,format="PNG",optimize=True)
            staged.replace(target)
        finally:
            staged.unlink(missing_ok=True)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--root",type=Path,default=Path.cwd())
    args=parser.parse_args()
    catalog=json.loads((args.root/"release-catalog.json").read_text(encoding="utf-8"))
    if catalog.get("schema")!=1: raise ValueError("Unrecognized catalog")
    folder=args.root/"card-icons"
    folder.mkdir(exist_ok=True)
    opener=build_opener(AssetRedirect)
    failed=False
    for app,row in catalog["apps"].items():
        try:
            render(app,row,folder,opener)
            print(app,row["version"],row["sha256"][:12],flush=True)
        except Exception as exc:
            print(f"{app}: {type(exc).__name__}: {exc}",flush=True)
            failed=True
    return int(failed)

if __name__=="__main__":
    raise SystemExit(main())
