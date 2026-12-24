import fs from 'node:fs';
import path from 'node:path';

function makePathError(message, code) {
  const err = new Error(message);
  err.code = code;
  return err;
}

// path.relative 跨 Windows 卷时返回绝对路径。只有完整的 .. 段才表示上级目录。
export function isOutsideRoot(relativePath) {
  return relativePath === '..' || relativePath.startsWith('..' + path.sep) || path.isAbsolute(relativePath);
}

/**
 * Walk every path component from baseDir down to targetPath and reject any symlink.
 * Handles macOS /var -> /private/var and /tmp -> /private/tmp aliases via realRoot fallback.
 */
export function assertNoSymlinkAncestors(rootDir, targetPath, { allowMissingLeaf = false } = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const realRoot = fs.realpathSync(resolvedRoot);
  const resolvedTarget = path.resolve(resolvedRoot, targetPath);

  let walkBase = null;
  let rel = null;

  const relFromResolved = path.relative(resolvedRoot, resolvedTarget);
  if (!isOutsideRoot(relFromResolved)) {
    walkBase = resolvedRoot;
    rel = relFromResolved;
  } else {
    const relFromReal = path.relative(realRoot, resolvedTarget);
    if (!isOutsideRoot(relFromReal)) {
      walkBase = realRoot;
      rel = relFromReal;
    } else {
      // Handle OS-level symlinked prefixes above rootDir (e.g. macOS /var -> /private/var or /tmp -> /private/tmp)
      // when rootDir is already canonicalized (e.g. process.cwd()) while targetPath uses the non-canonical alias.
      let probe = resolvedTarget;
      while (true) {
        try {
          const st = fs.lstatSync(probe);
          if (!st.isSymbolicLink() && fs.realpathSync(probe) === realRoot) {
            walkBase = realRoot;
            rel = path.relative(probe, resolvedTarget);
            break;
          }
        } catch {
          // Non-existent leaf or intermediate component; continue walking upward to locate rootDir
        }
        const parent = path.dirname(probe);
        if (parent === probe) break;
        probe = parent;
      }
    }
  }

  if (walkBase === null) {
    return {
      lexicallyInsideRoot: false,
      realRoot,
      resolvedRoot,
      resolvedTarget,
      lstat: null
    };
  }

  const segments = rel ? rel.split(path.sep).filter(Boolean) : [];
  let current = walkBase;
  let lastStat = null;

  for (let i = 0; i < segments.length; i++) {
    current = path.join(current, segments[i]);
    const isLeaf = i === segments.length - 1;
    let st;
    try {
      st = fs.lstatSync(current);
    } catch (err) {
      if (isLeaf && allowMissingLeaf && err && err.code === 'ENOENT') {
        return {
          lexicallyInsideRoot: true,
          realRoot,
          resolvedRoot,
          resolvedTarget,
          lstat: null,
          missingLeaf: true
        };
      }
      throw err;
    }

    if (st.isSymbolicLink()) {
      throw makePathError(
        'Refusing to access symlink or path traversing a symlinked ancestor.',
        'SYMLINK'
      );
    }
    lastStat = st;
  }

  if (segments.length === 0) {
    lastStat = fs.lstatSync(walkBase);
  }

  return {
    lexicallyInsideRoot: true,
    realRoot,
    resolvedRoot,
    resolvedTarget,
    lstat: lastStat,
    missingLeaf: false
  };
}

/**
 * Validate that a file path (and every ancestor directory beneath rootDir) contains no symlinks
 * and resolves inside realRoot when requireInsideRoot is true.
 */
export function assertSafeFilePath(rootDir, targetPath, { requireInsideRoot = true } = {}) {
  const ancestorCheck = assertNoSymlinkAncestors(rootDir, targetPath, {
    allowMissingLeaf: false
  });
  const { lexicallyInsideRoot, realRoot, resolvedTarget } = ancestorCheck;

  if (!lexicallyInsideRoot && requireInsideRoot) {
    throw makePathError('Refusing to access path outside repository root.', 'OUTSIDE_ROOT');
  }

  let lstat = ancestorCheck.lstat;
  if (!lstat) {
    lstat = fs.lstatSync(resolvedTarget);
    if (lstat.isSymbolicLink()) {
      throw makePathError('Refusing to access symlinked file.', 'SYMLINK');
    }
  }

  const realTarget = fs.realpathSync(resolvedTarget);
  if (requireInsideRoot && isOutsideRoot(path.relative(realRoot, realTarget))) {
    throw makePathError('Refusing to access path resolving outside repository root.', 'OUTSIDE_ROOT');
  }

  return {
    realRoot,
    realTarget,
    resolvedTarget,
    lstat
  };
}
