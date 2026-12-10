<%@ page import="java.util.Map" %>
<%@ page import="org.apache.cxf.fediz.service.oidc.logout.LogoutConfirmation" %>
<%@ page import="org.apache.commons.text.StringEscapeUtils" %>
<%
    LogoutConfirmation data = (LogoutConfirmation)request.getAttribute("data");
    String clientName = data.getClientName();
%>
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
    <title>Logout</title>
</head>
<body>
<h1 align="center">Logout</h1>
<div align="center">
<%
    if (clientName != null && !clientName.isEmpty()) {
%>
    <p>The application <b><%= StringEscapeUtils.escapeHtml4(clientName) %></b> has asked to log you out.</p>
<%
    }
%>
    <p>Do you want to log out?</p>
    <form action="<%= StringEscapeUtils.escapeHtml4(data.getLogoutUri()) %>" method="POST">
<%
    for (Map.Entry<String, String> param : data.getParams().entrySet()) {
%>
        <input type="hidden" name="<%= StringEscapeUtils.escapeHtml4(param.getKey()) %>"
               value="<%= StringEscapeUtils.escapeHtml4(param.getValue()) %>"/>
<%
    }
%>
        <input type="hidden" name="logout_csrfToken" value="<%= StringEscapeUtils.escapeHtml4(data.getCsrfToken()) %>"/>
        <input type="submit" value="Log out"/>
    </form>
</div>
</body>
</html>
