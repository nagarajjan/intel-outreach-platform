-- ============================================================================
-- Phase 1 Deliverable: Pre-Seeded 4 Baseline Entity Templates
-- ============================================================================

INSERT INTO entity_templates (
    template_id, tenant_id, category_id, slug, display_name, description,
    json_schema, pii_field_paths, default_outreach_prompt_template,
    is_shared_readonly, is_builtin
)
VALUES
(
    '10000000-0000-0000-0000-000000000001',
    NULL, NULL,
    'job_offerings',
    'Job Offerings',
    'Active technical and executive roles discovered from career pages, ATS feeds, or authorized job boards.',
    '{
      "type": "object",
      "required": ["company", "hiring_manager", "job_role", "job_description", "requirements", "country", "region", "contact_details"],
      "properties": {
        "company": {"type": "string", "title": "Company"},
        "hiring_manager": {"type": "string", "title": "Hiring Manager"},
        "job_role": {"type": "string", "title": "Job Role"},
        "job_description": {"type": "string", "title": "Job Description"},
        "requirements": {"type": "string", "title": "Requirements"},
        "country": {"type": "string", "title": "Country"},
        "region": {"type": "string", "title": "Region"},
        "contact_details": {
          "type": "object",
          "properties": {
            "email": {"type": "string", "format": "email"},
            "phone": {"type": "string"},
            "linkedin_url": {"type": "string"}
          }
        }
      }
    }'::jsonb,
    '["hiring_manager", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"]'::jsonb,
    'Draft a concise, compliant B2B recruitment partnership email and LinkedIn note to {{PERSON_1}} regarding the {{job_role}} opening at {{company}} in {{country}} ({{region}}). Align with the role requirements and include mandatory regional opt-out disclosures.',
    TRUE, TRUE
),
(
    '10000000-0000-0000-0000-000000000002',
    NULL, NULL,
    'product_service_offerings',
    'Product & Service Offerings',
    'B2B vendor/SaaS products and service offerings for partnership, procurement, or outbound intelligence.',
    '{
      "type": "object",
      "required": ["company", "offering_name", "contact_person", "product_details", "country", "region", "contact_details"],
      "properties": {
        "company": {"type": "string", "title": "Company"},
        "offering_name": {"type": "string", "title": "Offering Name"},
        "contact_person": {"type": "string", "title": "Contact Person"},
        "product_details": {"type": "string", "title": "Product Details"},
        "country": {"type": "string", "title": "Country"},
        "region": {"type": "string", "title": "Region"},
        "contact_details": {
          "type": "object",
          "properties": {
            "email": {"type": "string", "format": "email"},
            "phone": {"type": "string"},
            "linkedin_url": {"type": "string"}
          }
        }
      }
    }'::jsonb,
    '["contact_person", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"]'::jsonb,
    'Draft a compliant B2B outreach email and LinkedIn message to {{PERSON_1}} at {{company}} referencing their {{offering_name}} offering in {{country}}. Ground value proposition in category playbook chunks and attach regional compliance footer.',
    TRUE, TRUE
),
(
    '10000000-0000-0000-0000-000000000003',
    NULL, NULL,
    'sales_professionals',
    'Sales Professionals',
    'Enterprise account executives, SDRs, and channel leads mapped by territory and nature of sales.',
    '{
      "type": "object",
      "required": ["salesperson_name", "company", "nature_of_sales", "territory", "country", "region", "contact_details"],
      "properties": {
        "salesperson_name": {"type": "string", "title": "Salesperson Name"},
        "company": {"type": "string", "title": "Company"},
        "nature_of_sales": {"type": "string", "title": "Nature of Sales"},
        "territory": {"type": "string", "title": "Territory"},
        "country": {"type": "string", "title": "Country"},
        "region": {"type": "string", "title": "Region"},
        "contact_details": {
          "type": "object",
          "properties": {
            "email": {"type": "string", "format": "email"},
            "phone": {"type": "string"},
            "linkedin_url": {"type": "string"}
          }
        }
      }
    }'::jsonb,
    '["salesperson_name", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"]'::jsonb,
    'Draft a targeted peer/partner enablement message for {{PERSON_1}} ({{nature_of_sales}}, {{territory}}) at {{company}}. Keep tone consultative and include regional opt-out instructions.',
    TRUE, TRUE
),
(
    '10000000-0000-0000-0000-000000000004',
    NULL, NULL,
    'candidates',
    'Candidates',
    'Prospective talent profiles with verified experience, domain expertise, and skill sets.',
    '{
      "type": "object",
      "required": ["candidate_name", "expertise", "years_of_experience", "skills", "country", "region", "contact_details"],
      "properties": {
        "candidate_name": {"type": "string", "title": "Candidate Name"},
        "expertise": {"type": "string", "title": "Expertise"},
        "years_of_experience": {"type": "number", "title": "Years of Experience"},
        "skills": {"type": "array", "items": {"type": "string"}, "title": "Skills"},
        "country": {"type": "string", "title": "Country"},
        "region": {"type": "string", "title": "Region"},
        "contact_details": {
          "type": "object",
          "properties": {
            "email": {"type": "string", "format": "email"},
            "phone": {"type": "string"},
            "linkedin_url": {"type": "string"}
          }
        }
      }
    }'::jsonb,
    '["candidate_name", "contact_details.email", "contact_details.phone", "contact_details.linkedin_url"]'::jsonb,
    'Draft a respectful career opportunity outreach email and LinkedIn InMail to {{PERSON_1}} highlighting alignment with their {{expertise}} background ({{years_of_experience}} years). Note GDPR/PDPA source notice and opt-out link.',
    TRUE, TRUE
)
ON CONFLICT DO NOTHING;
