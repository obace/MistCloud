const decoder = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&apos;": "'",
};

function decode(text) {
  return text.replace(/&(?:amp|lt|gt|quot|apos);/g, (entity) => decoder[entity] || entity);
}

function localName(name) {
  const parts = name.split(":");
  return parts[parts.length - 1];
}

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

  function parseElement() {
    skipMisc();
    if (xml[i] !== "<" || xml.startsWith("</", i)) return null;
    i += 1;
    const nameStart = i;
    while (i < xml.length && !/[\s/>]/.test(xml[i])) i += 1;
    const name = localName(xml.slice(nameStart, i));
    while (i < xml.length && xml[i] !== ">" && !(xml[i] === "/" && xml[i + 1] === ">")) i += 1;
    const selfClosing = xml[i] === "/";
    if (selfClosing) i += 1;
    if (xml[i] === ">") i += 1;
    if (selfClosing) return { name, children: {}, text: "" };

    const children = {};
    let text = "";
    while (i < xml.length) {
      if (xml.startsWith("</", i)) {
        const end = xml.indexOf(">", i);
        i = end === -1 ? xml.length : end + 1;
        break;
      }
      if (xml.startsWith("<!--", i) || xml.startsWith("<?", i)) {
        skipMisc();
        continue;
      }
      if (xml[i] === "<") {
        const child = parseElement();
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
  return parseElement();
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
