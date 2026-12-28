"""Fix inverted provisioning in Zsign-Package c4ba9da before SwiftPM compiles it."""
from pathlib import Path
import sys

def prepare(source):
    start = source.index('ZFile::RemoveFileV("%s/embedded.mobileprovision"')
    end = source.index("if (!arrInjectDylibs.empty()", start)
    block = source[start:end]
    if (block.count("if (bRemoveProvision)") != 1 or
        'WriteFileV(pSignAsset->m_strProvData, "%s/embedded.mobileprovision"' not in block or
        'if (m_bRemoveProvision && strKey == "embedded.mobileprovision")' not in source):
        raise RuntimeError("Review provisioning logic before updating Zsign")
    # Keep the new profile in the resource seal. Never inject it after signing.
    return source[:start] + block.replace("if (bRemoveProvision)", "if (!bRemoveProvision)") + source[end:]

if __name__ == "__main__":
    path = Path(sys.argv[1]) / "src/bundle.cpp"
    fixed = prepare(path.read_text())
    path.write_text(fixed)
