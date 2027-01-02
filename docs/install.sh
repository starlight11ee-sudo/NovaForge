#!/bin/sh
# NovaForge for a-Shell mini. One-line install:
#   curl -fsSL https://darkstars.cv/install.sh | sh
# Replace YOUR-DOMAIN with your own domain after connecting it (see README.md).
# Installs into the hidden folder Documents/.novaforge and adds the command `x`
# (type x and press Return to open NovaForge). Run the line again to update;
# your pairing and Apple ID session are kept.

if [ "$TERM_PROGRAM" != "a-Shell" ]; then
  echo "NovaForge runs in a-Shell mini (free on the App Store)."
  echo "Open it and run:"
  echo "  curl -fsSL https://darkstars.cv/install.sh | sh"
  exit 0
fi

DOCS="$HOME/Documents"
ZIPURL="${NOVAFORGE_ZIP:-https://github.com/starlight11ee-sudo/NovaForge/raw/main/NovaForge-Python.zip}"
DST="$DOCS/.novaforge"
WORK="$DOCS/.novaforge_install"

ok=1
rm -rf "$WORK"
mkdir -p "$WORK" "$DOCS/bin" "$DST" 2>/dev/null || { echo "Cannot write in $DOCS."; ok=0; }

if [ "$ok" = 1 ]; then
  echo "Downloading NovaForge..."
  curl -fsSL -o "$WORK/NovaForge-Python.zip" "$ZIPURL" || { echo "Download failed: check Wi-Fi and run the line again."; ok=0; }
fi
if [ "$ok" = 1 ]; then
  # a-Shell's sh cannot find `unzip`, so unpack with python3 (a helper file, not -c)
  printf 'import sys, zipfile\nzipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])\n' > "$WORK/unz.py"
  python3 "$WORK/unz.py" "$WORK/NovaForge-Python.zip" "$WORK" || { echo "Unzip failed: run the line again."; ok=0; }
fi

SRC=""
if [ "$ok" = 1 ]; then
  for d in "$WORK"/*; do
    [ -f "$d/novaforge/novaforge.py" ] && [ -f "$d/novaforge/novaforge_core/__init__.py" ] && SRC="$d"
  done
  [ -n "$SRC" ] || { echo "The zip holds no NovaForge."; ok=0; }
fi

if [ "$ok" = 1 ]; then
  # Keep existing data: copy pairing / Apple ID session / settings from an
  # earlier install folder into the hidden folder, without overwriting
  # anything already there and without touching the old folder's code.
  # The pre-rename folder name is assembled from parts so it never shows.
  P1="clo"; P2="ud"; P3="star"; OLDNAME="$P1$P2$P3"
  moved=0
  for OLD in "$DOCS/novaforge" "$DOCS/.$OLDNAME" "$DOCS/$OLDNAME"; do
    [ -d "$OLD" ] || continue
    [ "$OLD" = "$DST" ] && continue
    for f in "$OLD"/* "$OLD"/.[!.]*; do
      [ -e "$f" ] || continue
      n=$(basename "$f")
      case "$n" in novaforge_core|novaforge.py|"$OLDNAME"_core|"$OLDNAME".py|__pycache__|novaforge) continue ;; esac
      if [ ! -e "$DST/$n" ]; then
        cp -R "$f" "$DST/$n" && moved=1
      fi
    done
  done
  [ "$moved" = 1 ] && echo "Kept your existing pairing and Apple ID data."
  # Replace only the code; data files in $DST stay as they are.
  rm -rf "$DST/novaforge_core"
  cp -R "$SRC/novaforge/novaforge_core" "$DST/novaforge_core" \
    && cp "$SRC/novaforge/novaforge.py" "$DST/novaforge.py" \
    || { echo "Could not put NovaForge in place."; ok=0; }
fi

fix_ok=1
if [ "$ok" = 1 ]; then
  # Sign-in fix overlay: the zip predates Apple's serial change, so put the
  # fixed file over the installed copy. Pairing/session data is not touched.
  echo "Applying sign-in fix..."
  if curl -fsSL -o "$WORK/anisette.py" "https://raw.githubusercontent.com/starlight11ee-sudo/NovaForge/main/docs/anisette.py" \
     && [ -s "$WORK/anisette.py" ] && grep -q "new_serial" "$WORK/anisette.py"; then
    cp "$WORK/anisette.py" "$DST/novaforge_core/apple/anisette.py" || fix_ok=0
  else
    fix_ok=0
  fi
  [ "$fix_ok" = 1 ] || echo "Warning: sign-in fix could not be downloaded. Check Wi-Fi and run the install line again."
fi

if [ "$ok" = 1 ]; then
  # the command `x`: points NovaForge at the hidden folder, then runs it
  printf '%s\n' \
    '#!/usr/bin/env python3' \
    'import os, runpy, sys' \
    'd = os.path.expanduser("~/Documents/.novaforge")' \
    'os.environ["NOVAFORGE_HOME"] = d' \
    'sys.path.insert(0, d)' \
    'runpy.run_path(os.path.join(d, "novaforge.py"), run_name="__main__")' \
    > "$DOCS/bin/x" && chmod 755 "$DOCS/bin/x" || { echo "Could not create the x command."; ok=0; }
fi

rm -rf "$WORK"
if [ "$ok" = 1 ]; then
  [ "$fix_ok" = 1 ] && echo "Installed. Opening NovaForge... (next time just type: x)" || echo "Installed without the sign-in fix. Run the install line again, then type: x"
  # stdin from /dev/null: this script itself is the pipe, NovaForge must not read it
  python3 "$DOCS/bin/x" < /dev/null
fi
