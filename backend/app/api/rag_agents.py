"""RAG Knowledge Base, AI Security Assistant Chat & Multi-Agent Workflow API Routes."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.agents.workflow import run_multi_agent_investigation
from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import (
    AgentExecutionLog,
    AuditLog,
    ChatMessage,
    Conversation,
    Incident,
    KnowledgeDocument,
    SecurityEvent,
    User,
)
from app.rag.rag_service import rag_service
from app.schemas.api_schemas import AgentAnalyseRequest, ChatRequest, KnowledgeSearchRequest
from app.security.auth import require_permission

router = APIRouter(tags=["RAG & AI Agents"])
settings = get_settings()

ALLOWED_KB_EXTENSIONS = {"pdf", "docx", "txt", "md", "json"}


@router.post("/knowledge/upload")
async def upload_knowledge_document(
    file: UploadFile = File(...),
    title: Optional[str] = Form(default=None),
    category: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("knowledge:manage")),
):
    filename = file.filename or "document.txt"
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    if ext not in ALLOWED_KB_EXTENSIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported file type '.{ext}'. Allowed: pdf, docx, txt, md, json")

    raw_bytes = await file.read()
    if len(raw_bytes) > settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"File exceeds {settings.MAX_UPLOAD_SIZE_MB} MB limit")

    res = rag_service.ingest_document(
        db=db,
        filename=filename,
        content_bytes=raw_bytes,
        title=title,
        category=category,
        uploaded_by=current_user.id,
    )
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action="KNOWLEDGE_UPLOAD",
            resource_type="KnowledgeDocument",
            resource_id=res.get("document_id"),
            details=f"Uploaded {filename} ({res.get('status')})",
        )
    )
    db.commit()
    return res


@router.post("/knowledge/search")
def search_knowledge(
    payload: KnowledgeSearchRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("knowledge:read")),
):
    return rag_service.search(
        db=db,
        query=payload.query,
        category=payload.category,
        top_k=payload.top_k,
        use_hybrid=payload.use_hybrid,
    )


@router.get("/knowledge/documents")
def list_knowledge_documents(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("knowledge:read")),
):
    docs = db.query(KnowledgeDocument).order_by(KnowledgeDocument.created_at.desc()).all()
    return {
        "items": [
            {
                "id": d.id,
                "title": d.title,
                "filename": d.filename,
                "category": d.category,
                "chunk_count": d.chunk_count,
                "created_at": d.created_at.isoformat(),
            }
            for d in docs
        ]
    }


@router.post("/chat")
def security_assistant_chat(
    payload: ChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("chat:use")),
):
    if payload.conversation_id:
        conv = (
            db.query(Conversation)
            .filter(Conversation.id == payload.conversation_id, Conversation.user_id == current_user.id)
            .first()
        )
        if not conv:
            raise HTTPException(status_code=404, detail="Conversation not found")
    else:
        conv = Conversation(user_id=current_user.id, title=payload.message[:80])
        db.add(conv)
        db.flush()

    extra_parts = []
    if payload.incident_id:
        inc = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        if inc:
            extra_parts.append(f"Incident {inc.incident_code} ({inc.severity}, {inc.status}): {inc.title} - {inc.description}")
    if payload.include_logs_context:
        recent_evs = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(5).all()
        if recent_evs:
            extra_parts.append(
                "Recent Security Events:\n"
                + "\n".join(f"- [{e.severity}] {e.event_category}: {e.description}" for e in recent_evs)
            )

    db.add(ChatMessage(conversation_id=conv.id, role="user", content=payload.message))
    reply = rag_service.generate_grounded_answer(db, payload.message, extra_context="\n".join(extra_parts))

    assistant_msg = ChatMessage(
        conversation_id=conv.id,
        role="assistant",
        content=reply["answer"],
        citations=reply["citations"],
    )
    db.add(assistant_msg)
    db.commit()

    return {
        "conversation_id": conv.id,
        "answer": reply["answer"],
        "citations": reply["citations"],
        "provider_used": reply["provider_used"],
        "uncertainty_note": reply["uncertainty_note"],
    }


@router.get("/chat/conversations")
def list_conversations(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("chat:use")),
):
    convs = (
        db.query(Conversation)
        .filter(Conversation.user_id == current_user.id)
        .order_by(Conversation.updated_at.desc())
        .limit(30)
        .all()
    )
    return {
        "items": [
            {"id": c.id, "title": c.title, "created_at": c.created_at.isoformat()}
            for c in convs
        ]
    }


@router.get("/chat/conversations/{conversation_id}")
def get_conversation_messages(
    conversation_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("chat:use")),
):
    conv = (
        db.query(Conversation)
        .filter(Conversation.id == conversation_id, Conversation.user_id == current_user.id)
        .first()
    )
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation not found")
    msgs = db.query(ChatMessage).filter(ChatMessage.conversation_id == conv.id).order_by(ChatMessage.created_at.asc()).all()
    return {
        "id": conv.id,
        "title": conv.title,
        "messages": [
            {
                "id": m.id,
                "role": m.role,
                "content": m.content,
                "citations": m.citations or [],
                "created_at": m.created_at.isoformat(),
            }
            for m in msgs
        ],
    }


@router.post("/agents/analyse")
def run_agent_analysis(
    payload: AgentAnalyseRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("agents:run")),
):
    result = run_multi_agent_investigation(
        db=db,
        incident_id=payload.incident_id,
        event_description=payload.event_description or "",
        network_flow=payload.network_flow.model_dump() if payload.network_flow else None,
        email=payload.email.model_dump() if payload.email else None,
        login_event=payload.login_event.model_dump() if payload.login_event else None,
        requested_by=current_user.full_name,
    )
    db.add(
        AuditLog(
            actor_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role.name if current_user.role else "Unknown",
            action="AGENT_WORKFLOW_RUN",
            resource_type="AgentWorkflow",
            resource_id=result["workflow_run_id"],
            details=f"Executed {result['steps_executed']} multi-agent steps",
        )
    )
    db.commit()
    return result


@router.get("/agents/status/{workflow_run_id}")
def get_agent_workflow_status(
    workflow_run_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:read")),
):
    logs = (
        db.query(AgentExecutionLog)
        .filter(AgentExecutionLog.workflow_run_id == workflow_run_id)
        .order_by(AgentExecutionLog.step_order.asc())
        .all()
    )
    if not logs:
        raise HTTPException(status_code=404, detail="Agent workflow run not found")
    return {
        "workflow_run_id": workflow_run_id,
        "steps": [
            {
                "step_order": l.step_order,
                "agent_name": l.agent_name,
                "status": l.status,
                "summary": l.summary,
                "tokens_used": l.tokens_used,
                "duration_ms": l.duration_ms,
                "output_payload": l.output_payload,
                "created_at": l.created_at.isoformat(),
            }
            for l in logs
        ],
    }


@router.get("/agents/logs")
def list_recent_agent_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("incidents:read")),
):
    logs = db.query(AgentExecutionLog).order_by(AgentExecutionLog.created_at.desc()).limit(60).all()
    return {
        "items": [
            {
                "id": l.id,
                "workflow_run_id": l.workflow_run_id,
                "incident_id": l.incident_id,
                "agent_name": l.agent_name,
                "status": l.status,
                "step_order": l.step_order,
                "summary": l.summary,
                "tokens_used": l.tokens_used,
                "duration_ms": l.duration_ms,
                "created_at": l.created_at.isoformat(),
            }
            for l in logs
        ]
    }
