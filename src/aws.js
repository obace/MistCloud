import { child, items, parseXml, text } from "./xml.js";

const encoder = new TextEncoder();

function toHex(buffer) {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(data) {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  return toHex(await crypto.subtle.digest("SHA-256", bytes));
}

async function hmac(key, data) {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(data)));
}

async function signingKey(secret, dateStamp, region, service) {
  const kDate = await hmac(encoder.encode(`AWS4${secret}`), dateStamp);
  const kRegion = await hmac(kDate, region);
  const kService = await hmac(kRegion, service);
  return hmac(kService, "aws4_request");
}

function amzDate(now = new Date()) {
  const iso = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return { amz: iso, date: iso.slice(0, 8) };
}

function encodeRfc3986(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

async function signedFetch({ credentials, region, service, host, method, path, query, headers, body }) {
  const { amz, date } = amzDate();
  const payload = body || "";
  const payloadHash = await sha256Hex(payload);
  const allHeaders = {
    host,
    "x-amz-date": amz,
    "x-amz-content-sha256": payloadHash,
    ...headers,
  };
  if (credentials.sessionToken) allHeaders["x-amz-security-token"] = credentials.sessionToken;

  const signedHeaderNames = Object.keys(allHeaders)
    .map((name) => name.toLowerCase())
    .sort();
  const canonicalHeaders = signedHeaderNames
    .map((name) => {
      const original = Object.keys(allHeaders).find((key) => key.toLowerCase() === name);
      return `${name}:${String(allHeaders[original]).trim().replace(/\s+/g, " ")}\n`;
    })
    .join("");
  const signedHeaders = signedHeaderNames.join(";");
  const canonicalRequest = [
    method,
    path,
    query || "",
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");
  const credentialScope = `${date}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amz, credentialScope, await sha256Hex(canonicalRequest)].join("\n");
  const signature = toHex(await hmac(await signingKey(credentials.secretAccessKey, date, region, service), stringToSign));
  allHeaders.authorization = `AWS4-HMAC-SHA256 Credential=${credentials.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const url = `https://${host}${path}${query ? `?${query}` : ""}`;
  const response = await fetch(url, {
    method,
    headers: allHeaders,
    body: method === "GET" ? undefined : payload,
  });
  const raw = await response.text();
  return { ok: response.ok, status: response.status, raw };
}

function formBody(params) {
  return Object.entries(params)
    .filter(([, value]) => value !== undefined && value !== null && value !== "")
    .map(([key, value]) => `${encodeRfc3986(key)}=${encodeRfc3986(String(value))}`)
    .join("&");
}

function awsError(raw, fallback) {
  const xml = parseXml(raw);
  const errorNode = child(child(xml, "Errors"), "Error") || child(xml, "Error") || xml;
  const message = text(errorNode, "Message") || text(xml, "message") || fallback;
  const code = text(errorNode, "Code") || text(xml, "Code") || "";
  const error = new Error(code ? `${code}: ${message}` : message);
  error.code = code;
  return error;
}

export async function ec2(credentials, region, action, params = {}) {
  const body = formBody({ Action: action, Version: "2016-11-15", ...params });
  const result = await signedFetch({
    credentials,
    region,
    service: "ec2",
    host: `ec2.${region}.amazonaws.com`,
    method: "POST",
    path: "/",
    query: "",
    headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
    body,
  });
  if (!result.ok) throw awsError(result.raw, `EC2 ${action} 失败 (${result.status})`);
  return parseXml(result.raw);
}

function missingEndpointError(raw, status) {
  const text = String(raw || "");
  if (/error code:\s*1016/i.test(text) || status === 530) {
    const error = new Error("这个区域没有该服务的入口");
    error.code = "EndpointMissing";
    return error;
  }
  return null;
}

export async function sts(credentials, action, params = {}) {
  const body = formBody({ Action: action, Version: "2011-06-15", ...params });
  const result = await signedFetch({
    credentials,
    region: "us-east-1",
    service: "sts",
    host: "sts.amazonaws.com",
    method: "POST",
    path: "/",
    query: "",
    headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
    body,
  });
  if (!result.ok) throw awsError(result.raw, `STS ${action} 失败 (${result.status})`);
  return parseXml(result.raw);
}

export async function lightsail(credentials, region, operation, payload = {}) {
  const body = JSON.stringify(payload);
  const result = await signedFetch({
    credentials,
    region,
    service: "lightsail",
    host: `lightsail.${region}.amazonaws.com`,
    method: "POST",
    path: "/",
    query: "",
    headers: {
      "content-type": "application/x-amz-json-1.1",
      "x-amz-target": `Lightsail_20161128.${operation}`,
    },
    body,
  });
  let data = {};
  try {
    data = result.raw ? JSON.parse(result.raw) : {};
  } catch {
    data = { message: result.raw };
  }
  if (!result.ok) {
    const missing = missingEndpointError(result.raw, result.status);
    if (missing) throw missing;
    const message = data.message || data.Message || `Lightsail ${operation} 失败 (${result.status})`;
    const error = new Error(data.__type ? `${data.__type}: ${message}` : message);
    error.code = data.__type || "";
    throw error;
  }
  return data;
}

export async function getCallerIdentity(credentials) {
  const xml = await sts(credentials, "GetCallerIdentity");
  const result = child(xml, "GetCallerIdentityResult") || xml;
  return {
    account: text(result, "Account"),
    arn: text(result, "Arn"),
    userId: text(result, "UserId"),
  };
}

export async function listEc2Regions(credentials) {
  const xml = await ec2(credentials, "us-east-1", "DescribeRegions", { AllRegions: "false" });
  return items(xml, "regionInfo")
    .map((item) => text(item, "regionName"))
    .filter(Boolean)
    .sort();
}

export async function listLightsailRegions(credentials) {
  const data = await lightsail(credentials, "us-east-1", "GetRegions", {});
  return (data.regions || []).map((region) => region.name).filter(Boolean).sort();
}

function tagName(instance) {
  const tags = items(instance, "tagSet");
  const name = tags.find((tag) => text(tag, "key") === "Name");
  return name ? text(name, "value") : "";
}

function primaryEni(instance) {
  const enis = items(instance, "networkInterfaceSet");
  return (
    enis.find((eni) => text(child(eni, "attachment"), "deviceIndex") === "0") ||
    enis[0] ||
    null
  );
}

function instanceAddress(instance) {
  const eni = primaryEni(instance);
  const association = child(eni, "association");
  const carrierIp = text(association, "carrierIp") || text(eni, "carrierIp");
  const publicIp = text(instance, "ipAddress") || text(association, "publicIp") || text(eni, "publicIp");
  return {
    eniId: text(eni, "networkInterfaceId"),
    privateIp: text(instance, "privateIpAddress") || text(eni, "privateIpAddress"),
    publicIp,
    carrierIp,
    allocationId: text(association, "allocationId"),
    associationId: text(association, "associationId"),
  };
}

export async function listWavelengthZones(credentials, region) {
  const xml = await ec2(credentials, region, "DescribeAvailabilityZones", {
    "Filter.1.Name": "zone-type",
    "Filter.1.Value.1": "wavelength-zone",
    AllAvailabilityZones: "true",
  });
  return items(xml, "availabilityZoneInfo").map((zone) => ({
    zoneName: text(zone, "zoneName"),
    networkBorderGroup: text(zone, "networkBorderGroup") || text(zone, "zoneName"),
    groupName: text(zone, "groupName"),
    state: text(zone, "zoneState"),
  }));
}

export async function listEc2Instances(credentials, region) {
  const wavelengthZones = await listWavelengthZones(credentials, region).catch(() => []);
  const wavelength = new Map(wavelengthZones.map((zone) => [zone.zoneName, zone]));
  const instances = [];
  let nextToken = "";
  do {
    const xml = await ec2(credentials, region, "DescribeInstances", nextToken ? { NextToken: nextToken } : {});
    for (const reservation of items(xml, "reservationSet")) {
      for (const instance of items(reservation, "instancesSet")) {
        const zone = text(child(instance, "placement"), "availabilityZone");
        const address = instanceAddress(instance);
        const wavelengthZone = wavelength.get(zone) || (zone.includes("wlz") ? { zoneName: zone, networkBorderGroup: zone } : null);
        const kind = wavelengthZone ? "wavelength" : "ec2";
        let ipType = "none";
        if (address.carrierIp) ipType = "carrier";
        else if (address.allocationId) ipType = "elastic";
        else if (address.publicIp) ipType = "public";
        instances.push({
          kind,
          id: text(instance, "instanceId"),
          name: tagName(instance) || text(instance, "instanceId"),
          region,
          zone,
          state: text(child(instance, "instanceState"), "name"),
          instanceType: text(instance, "instanceType"),
          privateIp: address.privateIp,
          publicIp: address.carrierIp || address.publicIp || "",
          ipType,
          allocationId: address.allocationId,
          associationId: address.associationId,
          eniId: address.eniId,
          networkBorderGroup: wavelengthZone?.networkBorderGroup || region,
        });
      }
    }
    nextToken = text(xml, "nextToken");
  } while (nextToken);
  return instances;
}

export async function listLightsailInstances(credentials, region) {
  const instances = [];
  let pageToken = "";
  try {
    do {
      const data = await lightsail(credentials, region, "GetInstances", pageToken ? { pageToken } : {});
      for (const instance of data.instances || []) {
        instances.push({
          kind: "lightsail",
          id: instance.name,
          name: instance.name,
          region,
          zone: instance.location?.availabilityZone || "",
          state: instance.state?.name || "",
          instanceType: instance.bundleId || instance.blueprintId || "",
          privateIp: instance.privateIpAddress || "",
          publicIp: instance.publicIpAddress || "",
          ipType: instance.isStaticIp ? "static" : instance.publicIpAddress ? "public" : "none",
          allocationId: "",
          associationId: "",
          eniId: "",
          networkBorderGroup: region,
        });
      }
      pageToken = data.nextPageToken || "";
    } while (pageToken);
  } catch (error) {
    if (error.code === "EndpointMissing" || /error code:\s*1016|没有该服务的入口/i.test(error.message || "")) {
      return [];
    }
    throw error;
  }
  return instances;
}

async function waitForEc2State(credentials, region, instanceId, wanted, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const xml = await ec2(credentials, region, "DescribeInstances", { "InstanceId.1": instanceId });
    const reservation = items(xml, "reservationSet")[0];
    const instance = reservation ? items(reservation, "instancesSet")[0] : null;
    const state = text(child(instance, "instanceState"), "name");
    if (state === wanted) return state;
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  return null;
}

async function waitForLightsailOperation(credentials, region, operations) {
  const pending = (operations || []).filter((op) => op && !op.isTerminal);
  for (const operation of pending) {
    const start = Date.now();
    while (Date.now() - start < 25000) {
      const data = await lightsail(credentials, region, "GetOperation", { operationId: operation.id });
      const current = data.operation;
      if (current?.isTerminal) {
        if (current.status === "Failed") throw new Error(current.errorDetails || current.status || "Lightsail 操作失败");
        break;
      }
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
  }
}

export async function startInstance(credentials, target) {
  if (target.kind === "lightsail") {
    const data = await lightsail(credentials, target.region, "StartInstance", { instanceName: target.id });
    await waitForLightsailOperation(credentials, target.region, data.operations);
    return { message: "Lightsail 已提交开机" };
  }
  await ec2(credentials, target.region, "StartInstances", { "InstanceId.1": target.id });
  return { message: "EC2 已提交开机" };
}

export async function stopInstance(credentials, target) {
  if (target.kind === "lightsail") {
    const data = await lightsail(credentials, target.region, "StopInstance", { instanceName: target.id });
    await waitForLightsailOperation(credentials, target.region, data.operations);
    return { message: "Lightsail 已提交关机" };
  }
  await ec2(credentials, target.region, "StopInstances", { "InstanceId.1": target.id });
  return { message: "EC2 已提交关机" };
}

export async function deleteInstance(credentials, target) {
  if (target.kind === "lightsail") {
    const data = await lightsail(credentials, target.region, "DeleteInstance", { instanceName: target.id });
    await waitForLightsailOperation(credentials, target.region, data.operations);
    return { message: "Lightsail 实例已删除。若绑定了静态 IP，它会留在账户里，需要的话请另行释放。" };
  }
  await ec2(credentials, target.region, "TerminateInstances", { "InstanceId.1": target.id });
  return { message: "EC2 已提交终止。弹性 IP 或 Carrier IP 不会自动释放。" };
}

async function findAddress(credentials, region, predicate) {
  const xml = await ec2(credentials, region, "DescribeAddresses");
  return items(xml, "addressesSet").find(predicate) || null;
}

async function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function retryAddressNotFound(fn, attempts = 5, delayMs = 800) {
  let lastError;
  for (let i = 0; i < attempts; i += 1) {
    try {
      return await fn();
    } catch (error) {
      lastError = error;
      const isNotFound =
        error?.code === "InvalidAddressID.NotFound" ||
        /InvalidAddressID\.NotFound/i.test(error?.message || "");
      if (!isNotFound || i === attempts - 1) throw error;
      await sleep(delayMs * (i + 1));
    }
  }
  throw lastError;
}

async function rotateAllocatedAddress(credentials, instance, borderGroup) {
  const oldAllocationId = instance.allocationId;
  let oldAssociationId = instance.associationId;
  const oldIp = instance.publicIp;

  if (oldAllocationId && !oldAssociationId) {
    const found = await findAddress(
      credentials,
      instance.region,
      (item) => text(item, "allocationId") === oldAllocationId,
    ).catch(() => null);
    if (found) oldAssociationId = text(found, "associationId");
  }

  const allocated = await ec2(credentials, instance.region, "AllocateAddress", {
    Domain: "vpc",
    NetworkBorderGroup: borderGroup,
  });
  const newAllocationId = text(allocated, "allocationId");
  const newIp = text(allocated, "carrierIp") || text(allocated, "publicIp");
  if (!newAllocationId) {
    throw new Error("申请新 IP 失败，未返回 AllocationId");
  }

  let disassociatedOld = false;
  let associated;
  try {
    if (oldAssociationId) {
      await ec2(credentials, instance.region, "DisassociateAddress", {
        AssociationId: oldAssociationId,
      });
      disassociatedOld = true;
    }
    associated = await retryAddressNotFound(() =>
      ec2(credentials, instance.region, "AssociateAddress", {
        AllocationId: newAllocationId,
        NetworkInterfaceId: instance.eniId,
        AllowReassociation: "true",
      }),
    );
  } catch (error) {
    if (disassociatedOld && oldAllocationId) {
      await ec2(credentials, instance.region, "AssociateAddress", {
        AllocationId: oldAllocationId,
        NetworkInterfaceId: instance.eniId,
        AllowReassociation: "true",
      }).catch(() => {});
    }
    await retryAddressNotFound(() =>
      ec2(credentials, instance.region, "ReleaseAddress", {
        AllocationId: newAllocationId,
        NetworkBorderGroup: borderGroup,
      }),
    ).catch(() => {});
    throw error;
  }

  let releaseWarning = "";
  if (oldAllocationId && oldAllocationId !== newAllocationId) {
    try {
      await retryAddressNotFound(() =>
        ec2(credentials, instance.region, "ReleaseAddress", {
          AllocationId: oldAllocationId,
          NetworkBorderGroup: borderGroup,
        }),
      );
    } catch (error) {
      const isNotFound =
        error?.code === "InvalidAddressID.NotFound" ||
        /InvalidAddressID\.NotFound/i.test(error?.message || "");
      if (!isNotFound) throw error;
      releaseWarning = `（旧 IP ${oldAllocationId} 已解绑，释放时返回不存在，请留意 AWS 控制台）`;
    }
  }

  return {
    oldIp,
    newIp,
    allocationId: newAllocationId,
    associationId: text(associated, "associationId"),
    method: instance.kind === "wavelength" ? "carrier-rotate" : "elastic-rotate",
    message:
      (instance.kind === "wavelength"
        ? `已更换 Wavelength Carrier IP：${oldIp || "无"} → ${newIp}`
        : `已更换弹性 IP：${oldIp || "无"} → ${newIp}`) + releaseWarning,
  };
}

async function recyclePublicIpByEphemeralEip(credentials, instance) {
  const oldIp = instance.publicIp;
  if (instance.state !== "running") {
    return recyclePublicIpByRestart(credentials, instance);
  }
  const allocated = await ec2(credentials, instance.region, "AllocateAddress", { Domain: "vpc" });
  const allocationId = text(allocated, "allocationId");
  if (!allocationId) throw new Error("申请临时弹性 IP 失败");
  let associationId = "";
  try {
    const associated = await ec2(credentials, instance.region, "AssociateAddress", {
      AllocationId: allocationId,
      InstanceId: instance.id,
      AllowReassociation: "true",
    });
    associationId = text(associated, "associationId");
  } finally {
    if (associationId) {
      await ec2(credentials, instance.region, "DisassociateAddress", { AssociationId: associationId }).catch(() => {});
    }
    await ec2(credentials, instance.region, "ReleaseAddress", { AllocationId: allocationId }).catch(() => {});
  }
  const refreshed = (await listEc2Instances(credentials, instance.region)).find((item) => item.id === instance.id);
  const newIp = refreshed?.publicIp || "";
  return {
    oldIp,
    newIp,
    method: "ec2-ephemeral-eip",
    pending: !newIp,
    message: newIp
      ? `已免关机更换 EC2 动态公网 IP：${oldIp || "无"} → ${newIp}`
      : "已通过临时 EIP 轮换释放旧地址，新动态 IP 若尚未显示请稍后刷新。",
  };
}

async function recyclePublicIpByRestart(credentials, instance) {
  const oldIp = instance.publicIp;
  if (instance.state === "running") {
    await stopInstance(credentials, instance);
    const stopped = await waitForEc2State(credentials, instance.region, instance.id, "stopped");
    if (!stopped) {
      return {
        oldIp,
        newIp: "",
        method: "public-restart",
        pending: true,
        message: "已关机，等待停稳后再开机。公网 IP 会在重新启动后变化，请稍后刷新。",
      };
    }
  } else if (instance.state !== "stopped") {
    throw new Error(`当前状态是 ${instance.state}，不能通过开关机更换公网 IP`);
  }
  await startInstance(credentials, instance);
  const running = await waitForEc2State(credentials, instance.region, instance.id, "running", 20000);
  let newIp = "";
  if (running) {
    const refreshed = (await listEc2Instances(credentials, instance.region)).find((item) => item.id === instance.id);
    newIp = refreshed?.publicIp || "";
  }
  return {
    oldIp,
    newIp,
    method: "public-restart",
    pending: !newIp,
    message: newIp
      ? `已通过关机再开机更换公网 IP：${oldIp || "无"} → ${newIp}`
      : "已重新开机，新的公网 IP 可能还没分配完成，请稍后刷新。",
  };
}

async function rotateLightsailStaticIp(credentials, instance) {
  const staticIps = await lightsail(credentials, instance.region, "GetStaticIps", {});
  const current = (staticIps.staticIps || []).find((ip) => ip.attachedTo === instance.id || ip.ipAddress === instance.publicIp);
  const newName = `panel-${Date.now()}`;
  const allocated = await lightsail(credentials, instance.region, "AllocateStaticIp", { staticIpName: newName });
  try {
    await waitForLightsailOperation(credentials, instance.region, allocated.operations);
    const attached = await lightsail(credentials, instance.region, "AttachStaticIp", {
      staticIpName: newName,
      instanceName: instance.id,
    });
    await waitForLightsailOperation(credentials, instance.region, attached.operations);
  } catch (error) {
    const rollback = await lightsail(credentials, instance.region, "ReleaseStaticIp", { staticIpName: newName }).catch(() => null);
    if (rollback?.operations) {
      await waitForLightsailOperation(credentials, instance.region, rollback.operations).catch(() => {});
    }
    throw error;
  }
  if (current?.name && current.name !== newName) {
    const released = await lightsail(credentials, instance.region, "ReleaseStaticIp", { staticIpName: current.name });
    await waitForLightsailOperation(credentials, instance.region, released.operations);
  }
  const refreshed = await lightsail(credentials, instance.region, "GetInstance", { instanceName: instance.id });
  return {
    oldIp: instance.publicIp,
    newIp: refreshed.instance?.publicIpAddress || "",
    method: "lightsail-static-rotate",
    message: `已更换 Lightsail 静态 IP：${instance.publicIp || "无"} → ${refreshed.instance?.publicIpAddress || "待刷新"}`,
  };
}

async function recycleLightsailPublicIp(credentials, instance) {
  const oldIp = instance.publicIp;
  const tmpName = `panel-tmp-${Date.now()}`;
  const allocated = await lightsail(credentials, instance.region, "AllocateStaticIp", { staticIpName: tmpName });
  try {
    await waitForLightsailOperation(credentials, instance.region, allocated.operations);
    const attached = await lightsail(credentials, instance.region, "AttachStaticIp", {
      staticIpName: tmpName,
      instanceName: instance.id,
    });
    await waitForLightsailOperation(credentials, instance.region, attached.operations);
    const detached = await lightsail(credentials, instance.region, "DetachStaticIp", { staticIpName: tmpName });
    await waitForLightsailOperation(credentials, instance.region, detached.operations);
  } finally {
    const released = await lightsail(credentials, instance.region, "ReleaseStaticIp", { staticIpName: tmpName }).catch(() => null);
    if (released?.operations) {
      await waitForLightsailOperation(credentials, instance.region, released.operations).catch(() => {});
    }
  }
  const refreshed = await lightsail(credentials, instance.region, "GetInstance", { instanceName: instance.id });
  const newIp = refreshed.instance?.publicIpAddress || "";
  return {
    oldIp,
    newIp,
    method: "lightsail-ephemeral-static",
    message: `已免关机更换 Lightsail 动态公网 IP：${oldIp || "无"} → ${newIp || "待刷新"}`,
  };
}

export async function changeInstanceIp(credentials, instance) {
  if (instance.kind === "lightsail") {
    if (instance.ipType === "static") return rotateLightsailStaticIp(credentials, instance);
    return recycleLightsailPublicIp(credentials, instance);
  }

  if (instance.kind === "wavelength") {
    if (!instance.eniId) throw new Error("这台 Wavelength 实例没有主网卡，无法绑定 Carrier IP");
    if (instance.allocationId || instance.ipType === "carrier") {
      if (!instance.allocationId || !instance.associationId) {
        const found = await findAddress(
          credentials,
          instance.region,
          (item) => text(item, "carrierIp") === instance.publicIp || text(item, "instanceId") === instance.id,
        );
        if (found) {
          instance = {
            ...instance,
            allocationId: instance.allocationId || text(found, "allocationId"),
            associationId: instance.associationId || text(found, "associationId"),
          };
        }
      }
      return rotateAllocatedAddress(credentials, instance, instance.networkBorderGroup || instance.zone);
    }
    const allocated = await ec2(credentials, instance.region, "AllocateAddress", {
      Domain: "vpc",
      NetworkBorderGroup: instance.networkBorderGroup || instance.zone,
    });
    const allocationId = text(allocated, "allocationId");
    const newIp = text(allocated, "carrierIp") || text(allocated, "publicIp");
    if (!allocationId) {
      throw new Error("申请 Carrier IP 失败，未返回 AllocationId");
    }
    let associated;
    try {
      associated = await retryAddressNotFound(() =>
        ec2(credentials, instance.region, "AssociateAddress", {
          AllocationId: allocationId,
          NetworkInterfaceId: instance.eniId,
          AllowReassociation: "true",
        }),
      );
    } catch (error) {
      await retryAddressNotFound(() =>
        ec2(credentials, instance.region, "ReleaseAddress", {
          AllocationId: allocationId,
          NetworkBorderGroup: instance.networkBorderGroup || instance.zone,
        }),
      ).catch(() => {});
      throw error;
    }
    return {
      oldIp: instance.publicIp,
      newIp,
      allocationId,
      associationId: text(associated, "associationId"),
      method: "carrier-assign",
      message: `已为 Wavelength 实例分配并绑定 Carrier IP：${newIp}`,
    };
  }

  if (instance.ipType === "elastic" || instance.allocationId) {
    return rotateAllocatedAddress(credentials, instance, instance.region);
  }
  return recyclePublicIpByEphemeralEip(credentials, instance);
}

export function changeIpHint(instance) {
  if (instance.kind === "wavelength") {
    return "Wavelength 机器更换的是运营商 Carrier IP，必须在同一 Wavelength 区域重新分配并绑定到主网卡，不能套用普通弹性 IP，也不能靠开关机换地址。";
  }
  if (instance.kind === "lightsail" && instance.ipType === "static") {
    return "这台 Lightsail 绑定了静态 IP。更换时会申请新的静态 IP、挂到实例上，再释放旧地址。";
  }
  if (instance.kind === "lightsail") {
    return "这台 Lightsail 使用动态公网 IP。面板会临时绑定并立即解绑一个静态 IP，无需关机重启即可刷新为全新动态 IP。";
  }
  if (instance.ipType === "elastic") {
    return "这台 EC2 绑定了弹性 IP。更换时会申请新的弹性 IP、改绑到实例，再释放旧地址。";
  }
  return "这台 EC2 使用动态公网 IP。运行中会通过「临时 EIP 绑定再解绑释放」免关机换 IP（已关机实例则通过开机刷新）。";
}

const EC2_OS_PRESETS = [
  { id: "debian-12", label: "Debian 12 (Bookworm)", owner: "136693071363", pattern: "debian-12-amd64-*" },
  { id: "debian-11", label: "Debian 11 (Bullseye)", owner: "136693071363", pattern: "debian-11-amd64-*" },
  { id: "ubuntu-2404", label: "Ubuntu 24.04 LTS", owner: "099720109477", pattern: "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*" },
  { id: "ubuntu-2204", label: "Ubuntu 22.04 LTS", owner: "099720109477", pattern: "ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*" },
  { id: "al2023", label: "Amazon Linux 2023", owner: "137112412989", pattern: "al2023-ami-2023.*-x86_64" },
];

const EC2_INSTANCE_TYPES = [
  { id: "t2.nano", label: "t2.nano · 1 vCPU / 0.5 GiB" },
  { id: "t2.micro", label: "t2.micro · 1 vCPU / 1 GiB" },
  { id: "t2.small", label: "t2.small · 1 vCPU / 2 GiB" },
  { id: "t2.medium", label: "t2.medium · 2 vCPU / 4 GiB" },
  { id: "t2.large", label: "t2.large · 2 vCPU / 8 GiB" },
  { id: "t2.xlarge", label: "t2.xlarge · 4 vCPU / 16 GiB" },
  { id: "t2.2xlarge", label: "t2.2xlarge · 8 vCPU / 32 GiB" },
  { id: "t3.nano", label: "t3.nano · 2 vCPU / 0.5 GiB" },
  { id: "t3.micro", label: "t3.micro · 2 vCPU / 1 GiB" },
  { id: "t3.small", label: "t3.small · 2 vCPU / 2 GiB" },
  { id: "t3.medium", label: "t3.medium · 2 vCPU / 4 GiB" },
  { id: "t3.large", label: "t3.large · 2 vCPU / 8 GiB" },
  { id: "t3.xlarge", label: "t3.xlarge · 4 vCPU / 16 GiB" },
  { id: "t3.2xlarge", label: "t3.2xlarge · 8 vCPU / 32 GiB" },
  { id: "t3a.nano", label: "t3a.nano · 2 vCPU / 0.5 GiB" },
  { id: "t3a.micro", label: "t3a.micro · 2 vCPU / 1 GiB" },
  { id: "t3a.small", label: "t3a.small · 2 vCPU / 2 GiB" },
  { id: "t3a.medium", label: "t3a.medium · 2 vCPU / 4 GiB" },
  { id: "t3a.large", label: "t3a.large · 2 vCPU / 8 GiB" },
  { id: "t3a.xlarge", label: "t3a.xlarge · 4 vCPU / 16 GiB" },
  { id: "t3a.2xlarge", label: "t3a.2xlarge · 8 vCPU / 32 GiB" },
];

function toBase64Utf8(str) {
  const bytes = encoder.encode(str);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function buildRootUserData(rootPassword) {
  if (!rootPassword) return "";
  if (/[\r\n\0]/.test(rootPassword)) {
    throw new Error("root 密码不能包含换行或空字符");
  }
  const escaped = rootPassword.replace(/'/g, `'\\''`);
  return [
    "#!/bin/bash",
    `echo 'root:${escaped}' | chpasswd`,
    "sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config",
    "sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config",
    "if [ -d /etc/ssh/sshd_config.d ]; then",
    "  for f in /etc/ssh/sshd_config.d/*.conf; do",
    '    [ -f "$f" ] || continue',
    '    sed -i \'s/^#\\?PermitRootLogin.*/PermitRootLogin yes/\' "$f"',
    '    sed -i \'s/^#\\?PasswordAuthentication.*/PasswordAuthentication yes/\' "$f"',
    "  done",
    "fi",
    "systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || service ssh restart 2>/dev/null || true",
  ].join("\n");
}

export async function getCreateOptions(credentials, kind, region) {
  if (kind === "lightsail") {
    const [regionsData, bundlesData, blueprintsData] = await Promise.all([
      lightsail(credentials, region, "GetRegions", { includeAvailabilityZones: true }),
      lightsail(credentials, region, "GetBundles", { includeInactive: false }),
      lightsail(credentials, region, "GetBlueprints", { includeInactive: false }),
    ]);
    const regionInfo = (regionsData.regions || []).find((r) => r.name === region);
    const zones = (regionInfo?.availabilityZones || []).map((z) => z.zoneName).filter(Boolean);
    const bundles = (bundlesData.bundles || [])
      .filter((b) => b.isActive !== false && (b.supportedPlatforms || []).includes("LINUX_UNIX"))
      .sort((a, b) => (a.price || 0) - (b.price || 0) || (a.ramSizeInGb || 0) - (b.ramSizeInGb || 0))
      .map((b) => ({
        id: b.bundleId,
        name: b.name,
        price: b.price,
        cpu: b.cpuCount,
        ram: b.ramSizeInGb,
        disk: b.diskSizeInGb,
        transfer: b.transferPerMonthInGb,
        ipv6Only: String(b.bundleId || "").includes("ipv6"),
      }));
    const blueprints = (blueprintsData.blueprints || [])
      .filter((bp) => bp.isActive !== false && bp.type === "os" && bp.platform === "LINUX_UNIX")
      .map((bp) => ({
        id: bp.blueprintId,
        name: `${bp.name} ${bp.version || ""}`.trim(),
        group: bp.group || "",
      }));
    return { zones: zones.length ? zones : [`${region}a`], bundles, blueprints };
  }

  const azXml = await ec2(credentials, region, "DescribeAvailabilityZones", {
    "Filter.1.Name": "state",
    "Filter.1.Value.1": "available",
    "Filter.2.Name": "zone-type",
    "Filter.2.Value.1": "availability-zone",
  });
  const zones = items(azXml, "availabilityZoneInfo")
    .map((z) => text(z, "zoneName"))
    .filter(Boolean)
    .sort();
  return {
    zones,
    osPresets: EC2_OS_PRESETS.map(({ id, label }) => ({ id, label })),
    instanceTypes: EC2_INSTANCE_TYPES,
  };
}

async function resolveLatestAmi(credentials, region, osId) {
  const preset = EC2_OS_PRESETS.find((item) => item.id === osId);
  if (!preset) throw new Error("不支持的系统镜像预设");
  const images = [];
  let nextToken = "";
  let pages = 0;
  do {
    const params = {
      "Owner.1": preset.owner,
      "Filter.1.Name": "name",
      "Filter.1.Value.1": preset.pattern,
      "Filter.2.Name": "architecture",
      "Filter.2.Value.1": "x86_64",
      "Filter.3.Name": "state",
      "Filter.3.Value.1": "available",
      "Filter.4.Name": "virtualization-type",
      "Filter.4.Value.1": "hvm",
      "Filter.5.Name": "root-device-type",
      "Filter.5.Value.1": "ebs",
    };
    if (nextToken) params.NextToken = nextToken;
    const xml = await ec2(credentials, region, "DescribeImages", params);
    for (const img of items(xml, "imagesSet")) {
      const imageId = text(img, "imageId");
      if (imageId) {
        images.push({
          imageId,
          creationDate: text(img, "creationDate"),
          rootDeviceName: text(img, "rootDeviceName") || "/dev/xvda",
        });
      }
    }
    nextToken = text(xml, "nextToken");
    pages += 1;
  } while (nextToken && pages < 5);
  images.sort((a, b) => b.creationDate.localeCompare(a.creationDate));
  if (!images.length) throw new Error(`在 ${region} 未找到 ${preset.label} 镜像`);
  return images[0];
}

async function ensureOpenSecurityGroup(credentials, region) {
  const sgName = "aws-panel-open";
  const existingXml = await ec2(credentials, region, "DescribeSecurityGroups", {
    "Filter.1.Name": "group-name",
    "Filter.1.Value.1": sgName,
  }).catch(() => null);
  if (existingXml) {
    const existing = items(existingXml, "securityGroupInfo")[0];
    const groupId = text(existing, "groupId");
    if (groupId) return groupId;
  }

  const vpcXml = await ec2(credentials, region, "DescribeVpcs", {
    "Filter.1.Name": "isDefault",
    "Filter.1.Value.1": "true",
  });
  const vpcId = text(items(vpcXml, "vpcSet")[0], "vpcId");
  const createParams = {
    GroupName: sgName,
    GroupDescription: "Created by AWS Panel (open all traffic)",
  };
  if (vpcId) createParams.VpcId = vpcId;
  const createdXml = await ec2(credentials, region, "CreateSecurityGroup", createParams);
  const groupId = text(createdXml, "groupId");
  if (groupId) {
    await ec2(credentials, region, "AuthorizeSecurityGroupIngress", {
      GroupId: groupId,
      "IpPermissions.1.IpProtocol": "-1",
      "IpPermissions.1.IpRanges.1.CidrIp": "0.0.0.0/0",
    }).catch(() => {});
  }
  return groupId;
}

export async function createEc2Instance(credentials, options) {
  const { region, zone, name, osId, instanceType, diskSizeGb, rootPassword } = options;
  const ami = await resolveLatestAmi(credentials, region, osId);
  const sgId = await ensureOpenSecurityGroup(credentials, region).catch(() => "");
  const params = {
    ImageId: ami.imageId,
    InstanceType: instanceType || "t3.micro",
    MinCount: "1",
    MaxCount: "1",
  };
  if (zone) params["Placement.AvailabilityZone"] = zone;
  if (sgId) params["SecurityGroupId.1"] = sgId;
  if (diskSizeGb && Number(diskSizeGb) >= 8) {
    params["BlockDeviceMapping.1.DeviceName"] = ami.rootDeviceName;
    params["BlockDeviceMapping.1.Ebs.VolumeSize"] = String(Math.floor(Number(diskSizeGb)));
    params["BlockDeviceMapping.1.Ebs.VolumeType"] = "gp3";
  }
  if (rootPassword) {
    params.UserData = toBase64Utf8(buildRootUserData(rootPassword));
  }
  if (name) {
    params["TagSpecification.1.ResourceType"] = "instance";
    params["TagSpecification.1.Tag.1.Key"] = "Name";
    params["TagSpecification.1.Tag.1.Value"] = name;
  }
  const xml = await ec2(credentials, region, "RunInstances", params);
  const instance = items(xml, "instancesSet")[0];
  const instanceId = text(instance, "instanceId");
  const sgWarn = sgId ? " 注意：安全组 aws-panel-open 默认放行全部端口，建议初始化完成后按需收紧。" : "";
  return {
    id: instanceId,
    name: name || instanceId,
    region,
    message: `已提交创建 EC2 实例 ${name || instanceId}（${ami.imageId}），约 1 分钟后可用 root 密码登录。${sgWarn}`,
  };
}

export async function createLightsailInstance(credentials, options) {
  const { region, zone, name, bundleId, blueprintId, rootPassword } = options;
  const instanceName = name || `ls-${Date.now()}`;
  const payload = {
    instanceNames: [instanceName],
    availabilityZone: zone || `${region}a`,
    blueprintId,
    bundleId,
  };
  if (rootPassword) {
    payload.userData = buildRootUserData(rootPassword);
  }
  await lightsail(credentials, region, "CreateInstances", payload);
  return {
    id: instanceName,
    name: instanceName,
    region,
    message: `已提交创建 Lightsail 实例 ${instanceName}，约 1 分钟后可用 root 密码登录。`,
  };
}
