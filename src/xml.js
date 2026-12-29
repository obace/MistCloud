const decoder = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&apos;": "'",
};

function decode(text) {
  return text.replace(/&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/g, (entity) => {
    if (decoder[entity]) return decoder[entity];
    if (entity.startsWith("&#x")) {
      const code = parseInt(entity.slice(3, -1), 16);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : entity;
    }
    if (entity.startsWith("&#")) {
      const code = parseInt(entity.slice(2, -1), 10);
      return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : entity;
    }
    return entity;
  });
}

function localName(name) {
  const parts = name.split(":");
  return parts[parts.length - 1];
}

const MAX_XML_DEPTH = 128;

export function parseXml(input) {
  const xml = String(input || "").replace(/^\uFEFF/, "");
  let i = 0;

  function skipMisc() {
    while (i < xml.length) {
      if (xml.startsWith("<?", i)) {
        const end = xml.indexOf("?>", i);
        i = end === -1 ? xml.length : end + 2;
        continue;
      }
      if (xml.startsWith("<!--", i)) {
        const end = xml.indexOf("-->", i);
        i = end === -1 ? xml.length : end + 3;
        continue;
      }
      if (/\s/.test(xml[i])) {
        i += 1;
        continue;
      }
      break;
    }
  }

  function parseElement(depth = 0) {
    if (depth > MAX_XML_DEPTH) throw new Error("XML 嵌套层级过深");
    skipMisc();
    if (xml[i] !== "<" || xml.startsWith("</", i)) return null;
    if (xml.startsWith("<![CDATA[", i)) return null;
    i += 1;
    const nameStart = i;
    while (i < xml.length && !/[\s/>]/.test(xml[i])) i += 1;
    const name = localName(xml.slice(nameStart, i));
    while (i < xml.length && xml[i] !== ">" && !(xml[i] === "/" && xml[i + 1] === ">")) i += 1;
    const selfClosing = xml[i] === "/";
    if (selfClosing) i += 1;
    if (xml[i] === ">") i += 1;
    if (selfClosing) return { name, children: Object.create(null), text: "" };

    const children = Object.create(null);
    let text = "";
    while (i < xml.length) {
      if (xml.startsWith("</", i)) {
        const end = xml.indexOf(">", i);
        i = end === -1 ? xml.length : end + 1;
        break;
      }
      if (xml.startsWith("<![CDATA[", i)) {
        const end = xml.indexOf("]]>", i + 9);
        if (end === -1) {
          text += xml.slice(i + 9);
          i = xml.length;
        } else {
          text += xml.slice(i + 9, end);
          i = end + 3;
        }
        continue;
      }
      if (xml.startsWith("<!--", i) || xml.startsWith("<?", i)) {
        skipMisc();
        continue;
      }
      if (xml[i] === "<") {
        const child = parseElement(depth + 1);
        if (!child) break;
        if (children[child.name] === undefined) children[child.name] = child;
        else if (Array.isArray(children[child.name])) children[child.name].push(child);
        else children[child.name] = [children[child.name], child];
        continue;
      }
      const start = i;
      while (i < xml.length && xml[i] !== "<") i += 1;
      text += xml.slice(start, i);
    }
    return { name, children, text: decode(text).trim() };
  }

  skipMisc();
  return parseElement(0);
}

export function child(node, name) {
  if (!node || !node.children) return null;
  const value = node.children[name];
  if (!value) return null;
  return Array.isArray(value) ? value[0] : value;
}

export function children(node, name) {
  if (!node || !node.children || node.children[name] === undefined) return [];
  const value = node.children[name];
  return Array.isArray(value) ? value : [value];
}

export function text(node, name) {
  if (!name) return node?.text || "";
  return child(node, name)?.text || "";
}

export function items(node, listName) {
  const list = listName ? child(node, listName) : node;
  return children(list, "item");
}
