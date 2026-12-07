(() => {
  const clean = v => (v || "").replace(/\s+/g, " ").trim();
  const uniq = a => [...new Set((a || []).filter(Boolean))];
  const visible = el => {
    if (!el) return false;
    const s = getComputedStyle(el), r = el.getBoundingClientRect();
    return s.display !== "none" && s.visibility !== "hidden" && r.width > 0 && r.height > 0;
  };
  const emailRe = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i;
  const emailAllRe = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/ig;

  function emailFromNode(n) {
    if (!n) return "";
    for (const attr of ["email", "data-email", "data-sender", "data-hovercard-id"]) {
      const v = n.getAttribute?.(attr) || "";
      if (emailRe.test(v)) return v.match(emailRe)[0];
    }
    const text = clean(n.textContent);
    return emailRe.test(text) ? text.match(emailRe)[0] : "";
  }

  function nearestMessage(bodyNode) {
    return bodyNode?.closest(".h7") || bodyNode?.closest(".adn") || bodyNode?.closest(".gs") || bodyNode || document;
  }

  function bestSenderForBody(bodyNode) {
    const roots = [];
    const root = nearestMessage(bodyNode);
    if (root) roots.push(root);
    if (bodyNode?.parentElement) roots.push(bodyNode.parentElement);

    for (const r of roots) {
      const nodes = [...(r.querySelectorAll?.(".gD[email], .gD[data-hovercard-id], .go[email], [email]") || [])].filter(visible);
      for (const n of nodes) {
        const e = emailFromNode(n);
        if (e) return { email: e, node: n };
      }
    }
    const localText = clean(root?.innerText || "");
    const local = localText.match(emailAllRe);
    return { email: local?.[0] || "", node: null };
  }

  function senderNameFromNode(node, sender) {
    if (!node) return "";
    const aria = clean(node.getAttribute("name") || node.getAttribute("data-name") || node.getAttribute("aria-label") || "");
    if (aria && !emailRe.test(aria) && !/^(from|to|cc|bcc)$/i.test(aria)) return aria;
    const text = clean(node.textContent).replace(sender, "").trim();
    return text && !emailRe.test(text) ? text : "";
  }

  function extractVisibleAuth(root) {
    const scopeText = clean(root?.innerText || "");
    const fallbackText = clean(document.body?.innerText || "");
    const text = /mailed-by|signed-by/i.test(scopeText) ? scopeText : fallbackText;
    const mailedByMatches = [...text.matchAll(/mailed-by\s*[:\n]?\s*([a-z0-9.-]+\.[a-z]{2,})/ig)].map(m => m[1]);
    const signedByMatches = [...text.matchAll(/signed-by\s*[:\n]?\s*([a-z0-9.-]+\.[a-z]{2,})/ig)].map(m => m[1]);
    return { mailedBy: mailedByMatches.at(-1) || "", signedBy: signedByMatches.at(-1) || "" };
  }

  function extractAttachments(root) {
    const attachments = [];
    const selectors = [".aQH", ".aZo", "[download]", "[data-tooltip*='Download']", "[aria-label*='Download']", "[title*='Download']"];
    const re = /([^\s/\\<>:"']+\.(xlsm|xlam|docm|dotm|exe|js|vbs|scr|lnk|iso|hta|jar|zip|bat|cmd|ps1|pdf|docx?|xlsx?|pptx?))/i;
    for (const sel of selectors) {
      for (const n of root?.querySelectorAll?.(sel) || []) {
        const raw = clean(n.getAttribute("download") || n.getAttribute("data-tooltip") || n.getAttribute("aria-label") || n.getAttribute("title") || n.textContent);
        const m = raw.match(re);
        if (m && !attachments.some(a => a.name.toLowerCase() === m[1].toLowerCase())) attachments.push({ name: m[1] });
      }
    }
    return attachments;
  }

  function gmailExtract(messageIndex) {
    const bodies = [...document.querySelectorAll(".a3s")].filter(visible);
    const selectedIndex = Number.isInteger(messageIndex) && messageIndex >= 0 && messageIndex < bodies.length ? messageIndex : bodies.length - 1;
    const bodyNode = bodies[selectedIndex] || null;
    const root = nearestMessage(bodyNode);
    const senderInfo = bestSenderForBody(bodyNode);
    let sender = senderInfo.email;

    if (!sender) {
      const nodes = [...document.querySelectorAll(".gD[email], .go[email], [email]")].filter(visible);
      for (const n of nodes.reverse()) {
        const e = emailFromNode(n);
        if (e) { sender = e; break; }
      }
    }

    let senderName = senderNameFromNode(senderInfo.node, sender);
    if (!senderName && senderInfo.node) senderName = clean(senderInfo.node.getAttribute("name") || "");

    let subject = "";
    const subjectNodes = [...document.querySelectorAll("h2.hP,[data-subject],[role='heading']")].filter(visible);
    if (subjectNodes.length) subject = clean(subjectNodes.at(-1).textContent);
    if (!subject) subject = clean(document.title.replace(/\s+-\s+Gmail$/i, ""));

    const body = clean(bodyNode?.innerText || root?.innerText || "").slice(0, 50000);
    const anchorNodes = [...(bodyNode?.querySelectorAll?.("a[href]") || [])];
    const links = uniq(anchorNodes.map(a => a.href).filter(h => /^https?:/i.test(h)).filter(h => !/^https?:\/\/mail\.google\.com/i.test(h)));
    const link_texts = anchorNodes.map(a => ({text: clean(a.innerText || a.textContent || ""), href: a.href})).filter(x => /^https?:/i.test(x.href)).slice(0, 100);
    const rawMessageId =
      root?.getAttribute?.("data-message-id") ||
      root?.closest?.("[data-message-id]")?.getAttribute("data-message-id") ||
      root?.querySelector?.("[data-message-id]")?.getAttribute("data-message-id") ||
      root?.getAttribute?.("data-legacy-message-id") ||
      root?.closest?.("[data-legacy-message-id]")?.getAttribute("data-legacy-message-id") ||
      "";
    const messageId = rawMessageId.trim().replace(/^#/, "");
    const message_options = bodies.map((b, i) => {
      const r = nearestMessage(b), si = bestSenderForBody(b).email;
      return {index:i, sender:si || "Sender not exposed", subject: clean(document.querySelector("h2.hP")?.textContent || document.title), preview: clean(b.innerText).slice(0,100)};
    });

    const auth = extractVisibleAuth(root);
    return {
      sender, sender_name: senderName, subject, body, links, link_texts, attachments: extractAttachments(root),
      page_url: location.href, page_title: document.title, raw_headers: "", permmsgid: messageId,
      message_options, selected_message_index: selectedIndex, mailed_by: auth.mailedBy, signed_by: auth.signedBy, source_hint: "gmail-dom"
    };
  }

  function genericExtract() {
    const text = clean(document.body?.innerText || "");
    const senderNode = document.querySelector("[email],[data-email],[data-sender],.email-sender,.sender,.from");
    let sender = emailFromNode(senderNode);
    if (!sender) sender = (text.match(emailAllRe) || [""])[0];
    let subject = "";
    for (const sel of ["[data-subject]", "[name='subject']", ".hP", ".subject", "h1", "h2"]) {
      const n = document.querySelector(sel);
      if (n && clean(n.textContent)) { subject = clean(n.textContent); break; }
    }
    if (!subject) subject = clean(document.title);
    const links = uniq([...document.querySelectorAll("a[href]")].map(a => a.href).filter(h => /^https?:/i.test(h)).filter(h => h !== location.href));
    return { 
      sender, sender_name: senderNameFromNode(senderNode, sender), subject, 
      body: text.slice(0, 50000), links, attachments: extractAttachments(document), 
      page_url: location.href, page_title: document.title, raw_headers: "", 
      mailed_by: "", signed_by: "", source_hint: "generic" 
    };
  }

  function extract(messageIndex) {
    return location.hostname === "mail.google.com" || location.hostname.endsWith(".mail.google.com") 
      ? gmailExtract(messageIndex) 
      : genericExtract();
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.type === "FETCH_ORIGINAL") {
      chrome.runtime.sendMessage({type:"FETCH_GMAIL_ORIGINAL", permmsgid:message.permmsgid})
        .then(sendResponse).catch(error => sendResponse({ok:false, error:String(error)}));
      return true;
    }
    if (message?.type === "EXTRACT_EMAIL") {
      try { sendResponse(extract(message.message_index)); }
      catch (e) { 
        sendResponse({ 
          sender:"", subject:"", body:"", links:[], attachments:[], 
          page_url:location.href, page_title:document.title, raw_headers:"", source_hint:"error" 
        }); 
      }
      return true;
    }
  });

})();
