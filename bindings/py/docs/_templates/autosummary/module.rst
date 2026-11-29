{{ fullname | escape | underline }}

.. automodule:: {{ fullname }}
   :no-members:

{% block attributes %}
{%- if attributes %}
.. rubric:: Constants

{% for item in attributes %}
.. autodata:: {{ item }}
   :no-value:
{%- endfor %}
{% endif %}
{%- endblock %}

{% block functions %}
{%- if functions %}
.. rubric:: Functions

.. autosummary::
   :toctree:
{% for item in functions %}
   {{ item }}
{%- endfor %}
{% endif %}
{%- endblock %}

{% block classes %}
{%- if classes %}
.. rubric:: Classes

.. autosummary::
   :toctree:
{% for item in classes %}
   {{ item }}
{%- endfor %}
{% endif %}
{%- endblock %}

{% block exceptions %}
{%- if exceptions %}
.. rubric:: Exceptions

.. autosummary::
   :toctree:
{% for item in exceptions %}
   {{ item }}
{%- endfor %}
{% endif %}
{%- endblock %}

{% block modules %}
{%- if modules %}
.. rubric:: Modules

.. autosummary::
   :toctree:
   :recursive:
{% for item in modules %}
   {{ item }}
{%- endfor %}
{% endif %}
{%- endblock %}
