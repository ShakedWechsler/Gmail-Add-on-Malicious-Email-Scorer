/**
 * Main entry point for the Add-on.
 * Builds the UI when an email is opened.
 */
function loadAddOn(e) {
  var messageId = e.messageMetadata.messageId;
  
  var section = CardService.newCardSection()
      .addWidget(CardService.newTextParagraph()
          .setText("Run a comprehensive security scan (Local Simulation Mode)."))
      .addWidget(CardService.newTextButton()
          .setText("Analyze Now")
          .setOnClickAction(CardService.newAction()
              .setFunctionName("performAnalysis")
              .setParameters({"messageId": messageId})));
          
  return CardService.newCardBuilder()
      .addSection(section)
      .build();
}

/**
 * SIMULATION MODE: Performs all security analysis logic locally within Apps Script.
 * This version uses .push() instead of .append() to avoid errors.
 */
function performAnalysis(e) {
  var messageId = e.parameters.messageId;
  var message = GmailApp.getMessageById(messageId);
  var thread = message.getThread();
  var content = message.getPlainBody().toLowerCase();
  var sender = message.getFrom().toLowerCase();
  
  var score = 0;
  var threats = [];

  /*1. Trusted Domains Whitelist
  Check if sender belongs to a high-reputation domain and passed authentication*/
  var trustedDomains = ["google.com", "openu.ac.il", "microsoft.com"];
  var isTrusted = trustedDomains.some(function(domain) { return sender.indexOf(domain) !== -1; });
  
  if (isTrusted) {
    return buildResultCard({
      "score": 0,
      "verdict": "TRUSTED",
      "threats": ["Sender is from a verified trusted domain."]
    });
  }

  /* 2. Thread Analysis (Reply vs New Email)
    New emails from unknown senders are slightly riskier than ongoing conversations */
  if (thread.getMessages().length > 1) {
    score -= 15;
    threats.push("Part of an existing conversation thread ");
  } else {
    score += 10;
    threats.push("New email");
  }

  /*3. Executable File Detection*/
  var attachments = message.getAttachments();
  var hasExecutable = attachments.some(function(a) {
    var name = a.getName().toLowerCase();
    return name.endsWith('.exe') || name.endsWith('.bat') || name.endsWith('.sh') || name.endsWith('.vbs');
  });
  if (hasExecutable) {
    score += 70;
    threats.push("CRITICAL: Executable file detected. We recommend that you do not download or open this file.");
  }

  /* 4. Link Detection
  Search for URLs in the email body*/
  if (content.indexOf("http://") !== -1 || content.indexOf("https://") !== -1) {
    score += 30;
    threats.push("Warning: External link included. Avoid clicking if you don't know the sender. ");
  }
//  Authentication Status (SPF/DKIM)
  var rawContent = message.getRawContent().toLowerCase();
  if (rawContent.indexOf("spf=pass") === -1) {
    score += 40;
    threats.push("Authentication Check: Sender identity could not be verified ");
  }
  // 6. Keyword Heuristics
  var keywords = {"password": 20, "urgent": 15, "bank": 10, "login": 15, "user name" : 20};
  for (var key in keywords) {
    if (content.indexOf(key) !== -1) {
      score += keywords[key];
      threats.push("Suspicious keyword: '" + key );
    }
  }

  // Final Calculations
  score = Math.max(0, Math.min(score, 100));
  var verdict = score >= 70 ? "DANGEROUS" : (score >= 40 ? "SUSPICIOUS" : "SAFE");

  return buildResultCard({
    "score": score,
    "verdict": verdict,
    "threats": threats
  });
}
/**
 * Builds the UI card to display results.
 * Fixed the Header error by using the correct CardBuilder methods.
 */
function buildResultCard(result) {
  var color = result.verdict === "DANGEROUS" ? "#FF0000" : (result.verdict === "SUSPICIOUS" ? "#FFA500" : "#008000");
  
  // Create a section with a header
  var section = CardService.newCardSection()
      .setHeader("Scan Results") 
      .addWidget(CardService.newTextParagraph()
          .setText("<b>Verdict:</b> <font color=\"" + color + "\">" + result.verdict + "</font>"))
      .addWidget(CardService.newTextParagraph()
          .setText("<b>Risk Score:</b> " + result.score + "/100"))
      .addWidget(CardService.newDivider())
      .addWidget(CardService.newTextParagraph()
          .setText("<b>Findings:</b>\n• " + result.threats.join("\n• ")));

  // Return the card with a main header
  return CardService.newCardBuilder()
      .setHeader(CardService.newCardHeader().setTitle("Security Score"))
      .addSection(section)
      .build();
}