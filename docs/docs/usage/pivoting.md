# Pivot and investigate

In OpenCTI, all data are structured as an extensive knowledge graph, where every element is interconnected. The investigation functionality provides a powerful tool for pivoting on any entity or relationship within the platform. Pivoting enables users to explore and analyze connections between entities and relationships, facilitating a comprehensive understanding of the data.

To access investigations, navigate to the top right corner of the toolbar:

![Top menu investigation](assets/top-menu-investigation.png)

!!! note "Access restriction"

    When an investigation is created, it is initially visible only to the creator, allowing them to work on the investigation before deciding to share it. The sharing mechanism is akin to that of dashboards. For further details, refer to the [Access control section](dashboards.md#access-control-section) in the dashboard documentation page.

!!! note "Who can change an investigation"

    With view access to an investigation, you can explore its graph (select, search, hide, lay out and export it) but not change it: the actions adding entities, expanding them, rolling back an expansion, removing elements and creating relationships, sightings or nested relationships are hidden. A double click on an entity selects it without opening the expansion, and the entities you move keep their place in your view only.

    The same applies with edit access but without the `Create / Update investigations` capability.

    Editing the selected entity or relationship changes the knowledge itself, not the investigation: it follows the `Update knowledge` capability, as on the entity's page, whatever your access to the investigation.


## Perform investigation

### Select / search entity 
When selecting (or searching) an entity, the entities you have selected (or those matching your search) and their direct neighbours stay at full strength, while the rest of the graph fades, to emphasise your selection (or search).
Selected entities are circled with a halo and their names are written on a coloured pill; the entity you are currently seeing in the right panel has the strongest halo.
In addition, the right panel will have now a counter of the amount of selected entities to help you understand the amount of selected (or matching your search). 

![select entities in graph](assets/Select-entities-in-graph.png)


### Add entities

You can add any existing entity of the platform to your investigation with **Add an entity to this investigation**, the + in the graph toolbar. While the investigation is still empty, the middle of the graph also offers an **Add entities** button, which opens the same panel.

![Investigation bottom right menu](assets/investigation-bottom-right-menu.png)

After adding an entity, we can choose the entity and view its details in the panel that appears on the right of the screen.

On each node, we'll notice a bullet with a number inside, serving as a visual indication of how many entities are linked to it but not currently displayed in the graph. Keep in mind that this number is an approximation, which is why there's a "+" next to it. If there's no bullet displayed, it means there's nothing to expand from this node.

![Investigation workspace](assets/investigation-workspace.png)

### Expansion
To incorporate these linked entities into the graph, we just have to expand the nodes. Utilize the button with a 4-arrows logo in the mentioned menu, double-click on the entity directly, or right-click the entity and choose **Expand this entity** in its context menu. This action opens a new window where we can choose the types of entities and relationships we wish to expand. In the **Done** tab of the [Enrichment panel](#follow-enrichments), the **Expand with knowledge** icon of an entity drawn on the graph (not hidden or grouped) closes the panel, selects the entity and opens the same window for it.

The investigation graph shares the layouts, legend, hover cards, keyboard shortcuts and exports of every graph of the platform: see [Work with graphs](graphs.md).

![Investigation expand entity](assets/investigation-expand-entity.png)

For instance, in the image above, selecting the target _Malware_ and the relationship _Uses_ implies expanding in my investigation graph all _Malware_ linked to this node with a relationship of type _Uses_.

### Roll back expansion

Expanding a graph can add a lot of entities and relations, making it not only difficult to read but sometimes counterproductive since it brings entities and relations that are not useful to your investigations.
To solve this problem, there is a button to undo the last expansion.

When clicking on this button, we will retrieve the state in which your graph was before your expansion. As a result, please note that all add or remove actions made since the last expansion will be lost: in other words, if you have expanded your graph, and then have added some entities in your graph, when clicking on rollback button, the entities that you have added will not be in your graph.

![Investigation rollback popup](assets/investigation-rollback-popup.png)

You can roll back your investigation graph up to the last 10 expand actions.

### Create relationships

We can create a relationship between entities directly within our investigation. To achieve this, select multiple entities by clicking on them while holding down the shift key. Subsequently, a button appears at the bottom right to create one (or more, depending on the number of entities selected) relationships.

![Investigation create relationship](assets/investigation-create-relationship.png)

!!! note "Relationship creation"

    Creating a relationship in the investigation graph will generate the relationship in your knowledge base.


## Analyse techniques in the matrix view

The matrix view shows the attack patterns of your investigation on a tactics matrix, such as MITRE ATT&CK. With the heatmap active, you see at a glance which techniques the entities of your investigation use the most.

![Investigation matrix view with the heatmap](assets/investigation-matrix-view.png)

The matrix view displays only what is on the investigation graph and can be switched to from the header bar.

### Read the matrix

The matrix shows the techniques of one kill chain (e.g. MITRE ATT&CK 20), grouped in columns by tactic. The attack patterns of the investigation are highlighted. Active graph filters are ignored by the matrix view, which has its own [filters](#filter-the-matrix).

Hover a technique, or focus it with the keyboard, to see the entities of the investigation linked to it, under **Linked entities**. The list shows the first 10 names.

### Use the toolbar

The matrix view has its own toolbar, docked under the matrix. It holds everything the matrix view does. The tools of the graph, such as zoom or layout, are not in it.

The toolbar moved these tools from the page header and from the top of the matrix: the kill chain, the display of used techniques, the heatmap, the security posture and the image export. Filters and **Expand all** are new.

Hover a tool to see what it does. In a narrow window, some tools move to the **More actions** menu at the end of the toolbar. The export goes first, then the security posture, then the filters.

| Control | What it does |
|:---|:---|
| **Kill chain** | Selects the kill chain to show. The matrix opens on `mitre-attack` when it exists, otherwise on the first kill chain in alphabetical order. |
| **N attack patterns not shown** (note) | These attack patterns are on the graph but not highlighted in the matrix. Hover or focus the note to see why. **Outside the selected kill chain (N)**: they belong to another kill chain, have no kill chain phase, or are revoked; each is listed as its ID and name, such as `T1059 - Command and Scripting Interpreter`. **Hidden by filters (N)**: the filters left them without any linked entity, or under the minimum frequency; only their number is shown. An attack pattern in both cases counts once, outside the kill chain. |
| **Display only used techniques** (eye icon) | Hides the techniques that are not in the investigation. Click it again to display the whole matrix. |
| **Expand all** | Opens the sub-techniques of every technique. Click it again to close them. The choice stays when you switch to the graph and back. |
| **Displays heat map of attack pattern use** (flame icon) | Turns the heatmap on or off. The legend of the heatmap sits next to it. See [Read the heatmap](#read-the-heatmap). |
| **Filters** | Seven tools that change what the heatmap counts. See [Filter the matrix](#filter-the-matrix). |
| **Compare with my security posture** | Select one or more security platforms. The techniques of the investigation then show whether these security platforms cover them (`should-cover` relationships). Disabled while the investigation has no attack pattern. |
| **Export to image** | Saves the whole matrix as an image, in a light or a dark theme, with or without background. The image includes the legend when the heatmap is on. |

### Filter the matrix

Filters drop relationships before the matrix scores the techniques. A technique then counts fewer entities, or none. The frequency filter comes last and hides the techniques linked to too few entities. Use them to answer questions such as "what did this actor do in the last six months?".

Each filter shows a number on its button when it is in use. Hover a filter to read what it does.

| Filter | What it says | What it does |
|:---|:---|:---|
| **Filter by type** | Choose which linked entity types and relationship types (uses, indicates, contains) count towards the heatmap. | Lists the linked entity types under **Entities**, and the relationship types under **Relationships**. Uncheck a type to stop counting it. |
| **Filter by linked entity** | Count only the threat actors, intrusion sets, reports and other entities you pick. With none picked, all of them count. | Opens a searchable list of the entities linked to an attack pattern, grouped by entity type. Attack patterns are not listed, even when one uses another. Each entity you pick shows as a chip; the number on the button is how many you picked. The button is disabled when no attack pattern is linked to an entity. |
| **Filter by frequency** | Hide the techniques linked to fewer entities than the minimum you set, counted after the other filters. | Opens a slider and a number field, which always show the same value. A technique linked to exactly the minimum stays. The maximum is the highest score left by the other filters in the kill chain shown: a minimum stored above it applies as that maximum. A value typed outside the range is set to the nearest end. While no technique counts more than one entity, there is nothing to hide: the button is disabled, shows no number, and says **No technique is linked to more than one entity**. It is also disabled when no attack pattern is linked to an entity. |
| **Time range** | Count only the relationships dated within the range you set. | Opens a slider. A relationship counts when its start date is in the range. Without a start date, the first seen date, then the creation date, are used. A relationship with no date at all always counts. The button is disabled when no attack pattern is linked to an entity. |
| **Filter by marking** | Count only the data with the markings you keep. | Lists the markings in the investigation. Uncheck a marking to stop counting the data that carries it. Data without marking is listed as **None**. The button is disabled when no attack pattern is linked to an entity: otherwise it lists at least **None**. |
| **Filter by author** | Count only the data from the authors you keep. | Lists the authors in the investigation. Uncheck an author to stop counting the data they created. Data without author is listed as **None**. The button is disabled when no attack pattern is linked to an entity: otherwise it lists at least **None**. |
| **Clear all filters** | Remove every filter set on the Matrix view and show the whole matrix again. | Resets the six filters. Unlike the other filters, it shows no number. The button is disabled when no filter is active. |

The marking and author filters read the relationship and the linked entity. They do not read the attack pattern. A report, a grouping or a case that contains an attack pattern counts with its own marking and author.

!!! note "Filters apply to the matrix only"

    The filters of the matrix view do not change the graph, and the filters of the graph do not change the matrix.

The platform keeps the filters of each investigation in your browser. They stay when you switch between the graph and the matrix, and when you reload the page. They are not shared with other users or other browsers.

An attack pattern linked to an entity before the filters, and to none after them or under the minimum frequency, is hidden by filters: it is no longer highlighted, and it is counted in the **N attack patterns not shown** note. An attack pattern with no linked entity at all is never hidden by filters. With the heatmap on, it is not highlighted either (see [Read the heatmap](#read-the-heatmap)).

If no attack pattern is left linked to an entity with your filters, the heatmap button is disabled and its legend is hidden. Your heatmap choice comes back when you clear a filter.

### Read the heatmap

The heatmap colours each technique by how many entities of the investigation are linked to it: the more entities, the more red the colour.

#### How a technique is scored

The score of a technique is the number of distinct entities of the investigation linked to it by one of these relationships:

| Relationship | Example |
|:---|:---|
| `uses`, in either direction | An intrusion set, threat actor, malware or campaign uses the attack pattern. |
| `indicates`, towards the attack pattern | An indicator indicates the attack pattern. |
| `contains` | A report, a grouping or a case contains the attack pattern. |

- An entity counts once for a technique, even when several relationships link them.
- Other relationship types, such as `related-to` or `mitigates`, do not count.
- A sub-technique has its own score. The score of a technique is not the sum of the scores of its sub-techniques.

#### How the scale works

The scale has five colours, from light yellow (least used) to red (most used). It is relative: it runs from 1 to the highest score in the selected kill chain.

Because the scale is relative, compare colours within one matrix only: red means the most used technique here, not a fixed number of entities.

A technique with no score of its own but with scored sub-techniques gets a border in the colour of its highest-scoring sub-technique, even when it isn't on the graph itself.

With the heatmap on, an attack pattern of the investigation linked to no entity is not highlighted: it looks like a technique outside the investigation. It is not counted in the **N attack patterns not shown** note.


## Enrich from the graph

You can run [enrichment connectors](enrichment.md) on the entities of an investigation without leaving the graph. The results are not drawn straight away: you review them first and choose what to add, so that an enrichment bringing back many objects does not flood the investigation.

### Launch an enrichment

Select one or more entities or relationships of the same type, then either:

- open the **Enrichment** panel with the cloud button of the graph toolbar, pick one or more connectors under **Start an enrichment** and click **Enrich**;
- or right-click the selection and pick a connector under **Enrichment** (see [Context menu](graphs.md#context-menu)).

The enrichment runs as a [background task](background-tasks.md) and the panel opens on its **To review** tab. OpenCTI asks for a confirmation, listing the selected elements, only when more than 1000 elements are selected. Until the task is created, **Enrich** and the menu entry cannot be used again. Only the connectors that can enrich the selected type are offered. When the selection mixes types, or no connector can enrich it, the panel says **No connector available for the selected entities.** and the menu entry cannot be chosen.

### Follow enrichments

The **Enrichment** panel lists the enrichments launched from this investigation, grouped by enriched entity, then by connector. While elements are selected, it lists only their enrichments. It shows up to 5000 enrichments. Three tabs sort them:

- **To review**: the connector has finished and brought something new for the graph, which waits for your review.
- **In progress**: the connector is still running.
- **Done**: the enrichment has finished and nothing waits for review. An enrichment goes straight there when it brings nothing new for the graph: it changed nothing, only updated existing elements, the enriched entity included, or touched only what is already on the graph. A label, a marking, an author, an external reference or a kill chain phase it adds to the enriched entity is new and goes to review, and so is a relationship it creates to an entity that existed before but is not on the graph: the review adds that entity with it.

The cloud button of the toolbar carries a badge: the number of enrichments with results waiting, or, when none are waiting, the number in progress. Otherwise, a red dot means that an enrichment failed. The tooltip of the button spells the count out. The button is disabled while the investigation has no enrichment yet and you have nothing selected that you can enrich.

Next to each connector, **Refresh the knowledge using this connector** runs that connector again on the entity.

In the **Done** tab, hover the date of an enrichment to see whether it updated the enriched entity: **Entity updated** or **No change to the entity** shows in bold above its messages, and among them at the time the enrichment finished. A new label, marking or external reference on the entity is a change of the entity; a new relationship to it is not. Enrichments that ran before OpenCTI recorded what they changed show neither.

### Review the results

Each enrichment of the **To review** tab offers:

- **Review results**: lists only the data that the enrichment created or updated, counted by entity type and relationship type. Tick the types to add and click **Expand**: the entities of those types are added with their relationships to the enriched entity, and the enrichment is marked as reviewed. When the enrichment brought nothing that is not already on the graph, the dialog says **Nothing to add to the graph**; once the enrichment is marked as reviewed, **Expand with knowledge** in the **Done** tab opens the [expansion](#expansion) of the entity.
- **Add all to graph**: adds every result, without choosing types, after a confirmation, and marks the enrichment as reviewed.
- **Mark as reviewed**: moves the enrichment to **Done** without adding anything.
- **Delete**: removes the enrichment from the list. The data it brought into the platform stays.

**Review all** opens the results of every enrichment of the tab that has some, in one dialog. The results of an enrichment that failed cannot be reviewed; only **Mark as reviewed** and **Delete** apply to it.

### Who can enrich

| To | You need |
|:---|:---|
| See the **Enrichment** panel and the enrichments of the investigation | The `Access knowledge` capability. |
| Launch an enrichment, from the panel or the context menu | Edit or manage access to the investigation, and the `Create / Update investigations`, `Ask for knowledge enrichment` and `Create / Update knowledge` capabilities. |
| Run a connector again on an entity | Edit or manage access to the investigation, and the `Create / Update investigations` and `Ask for knowledge enrichment` capabilities. |
| Open the results of an enrichment | The `Manage connector state` or `Connectors API usage` capability. |
| Expand an entity from the **Done** tab | Edit or manage access to the investigation, and the `Create / Update investigations` capability. |
| Add results to the graph, mark them as reviewed, or delete an enrichment | What opening the results needs, plus edit or manage access to the investigation and the `Create / Update investigations` and `Ask for knowledge enrichment` capabilities. Deleting an enrichment of the investigation from the connector's page needs the same rights. |

With view access to the investigation and the capability to open results, you can open the results of an enrichment but not add them or mark them as reviewed; the dialog says so. **Add all to graph**, **Mark as reviewed**, **Delete** and **Expand with knowledge** are hidden.

The same applies with edit access but without the `Ask for knowledge enrichment` or the `Create / Update investigations` capability.

See [Access control](dashboards.md#access-control) for the levels of access and [Users and roles](../administration/users.md) for the capabilities.


## Capitalize on an investigation


### Export investigation

Users have the capability to export investigations, providing a way to share, document, or archive their findings.

- PDF and image formats: the header of the investigation exports it as a PDF, and the toolbar of its graph as a high-resolution image (see [Work with graphs](graphs.md#export)).
- Matrix view: the header exports the whole matrix as a PDF, and the matrix toolbar exports it as an image. Both show the heatmap and its legend when the heatmap is on, and the filtered matrix when filters are set, not only the visible area.
- STIX bundle: The platform allows the export of the entire content of an investigation graph as a STIX bundle. In the STIX format, all objects within the investigation graph are automatically aggregated into a Report object.

![Investigation export](assets/investigation-export.png)


### Turn investigation into a container

Users can efficiently collect and consolidate the findings of an investigation by adding the content into dedicated [containers](containers.md). The contents of an investigation can be imported into various types of containers, including:

- Grouping
- Incident Response
- Report
- Request for Information
- Request for Takedown

![investigation-turn-to-report-or-case.png](assets/investigation-turn-to-report-or-case.png)

We have the flexibility to choose between creating a new container on the fly or adding investigation content to an existing container. 

![investigation-turn-to-report-or-case-dialog-new-entity.png](assets/investigation-turn-to-report-or-case-dialog-new-entity.png)

![investigation-turn-to-report-or-case-dialog-new-entity-form.png](assets/investigation-turn-to-report-or-case-dialog-new-entity-form.png)

After clicking on the `ADD` button, the browser will redirect to the Knowledge tab of the container where we added the content of our investigation. If we added it to multiple containers, the redirection will be to the first of the list.

![investigation-turn-to-report-or-case-success.png](assets/investigation-turn-to-report-or-case-success.png)
